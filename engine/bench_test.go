package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/maskcore"
	"github.com/andreeyka/llm-guard/engine/internal/protocol"
)

type streamBenchResolver struct{}

func (streamBenchResolver) Resolve(_ context.Context, token domain.Placeholder) (domain.SecretText, bool, error) {
	if token != "[dlp:domain:XXXXXXXX]" {
		return domain.SecretText{}, false, nil
	}
	v, err := domain.NewSecretText("lab.test")
	return v, true, err
}

// BenchmarkStreamRestore uses established lanes in both revisions, including
// split markers and JSON arguments. New coverage is checked by regression tests.
func BenchmarkStreamRestore(b *testing.B) {
	for _, kind := range []string{"chat", "responses", "claude", "gemini", "arguments"} {
		b.Run(kind, func(b *testing.B) {
			format := domain.WireFormatOpenAIChat
			var frames [][]byte
			add := func(body string) { frames = append(frames, []byte("data: "+body+"\n\n")) }
			if kind == "claude" {
				format = domain.WireFormatClaude
				add(`{"type":"message_start","message":{"id":"m"}}`)
				add(`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`)
			}
			if kind == "gemini" {
				format = domain.WireFormatGemini
			}
			if kind == "responses" {
				format = domain.WireFormatOpenAIResponses
			}
			for i := 0; i < 128; i++ {
				pieces := []string{strings.Repeat("plain text ", 16) + "[dlp:dom", "ain:XXXXXXXX] end "}
				if kind == "arguments" {
					pieces = []string{`{"host":"[dlp:dom`, `ain:XXXXXXXX]","note":"` + strings.Repeat("plain text ", 16) + `"}`}
				}
				for _, piece := range pieces {
					switch kind {
					case "chat":
						add(fmt.Sprintf(`{"choices":[{"index":0,"delta":{"content":%q}}]}`, piece))
					case "responses":
						add(fmt.Sprintf(`{"type":"response.output_text.delta","item_id":"i","delta":%q}`, piece))
					case "claude":
						add(fmt.Sprintf(`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":%q}}`, piece))
					case "gemini":
						add(fmt.Sprintf(`{"candidates":[{"content":{"parts":[{"text":%q}]}}]}`, piece))
					case "arguments":
						add(fmt.Sprintf(`{"choices":[{"index":%d,"delta":{"tool_calls":[{"index":0,"function":{"arguments":%q}}]}}]}`, i, piece))
					}
				}
				if kind == "arguments" {
					add(fmt.Sprintf(`{"choices":[{"index":%d,"finish_reason":"tool_calls"}]}`, i))
				}
			}
			switch kind {
			case "chat", "arguments":
				add("[DONE]")
			case "responses":
				add(`{"type":"response.completed","response":{"id":"r","output":[]}}`)
			case "claude":
				add(`{"type":"content_block_stop","index":0}`)
				add(`{"type":"message_stop"}`)
			case "gemini":
				add(`{"candidates":[{"finishReason":"STOP"}]}`)
			}
			var size int
			for _, f := range frames {
				size += len(f)
			}
			b.SetBytes(int64(size * 16))
			b.ReportAllocs()
			measureCPU(b, func() {
				for b.Loop() {
					// Enough work per sample for the three-iteration comparison script.
					for repeat := 0; repeat < 16; repeat++ {
						s := protocol.NewPushStream(context.Background(), format, streamBenchResolver{}, protocol.StreamOptions{MaxPendingBytes: 1 << 20, MaxPendingFrames: 1024})
						for _, f := range frames {
							s.Feed(context.Background(), f)
							s.Take()
						}
						s.End(context.Background(), io.EOF)
						s.Take()
						if s.PassThrough() || len(s.Restored()) != 128 {
							b.Fatalf("stream failed: %v (%d restorations)", s.Cause(), len(s.Restored()))
						}
					}
				}
			})
		})
	}
}

type discardSink struct{}

func (discardSink) Emit(context.Context, Event) error { return nil }

type benchFingerprints struct{}

func (benchFingerprints) Fingerprint(_ context.Context, r FingerprintRequest) (ValueFingerprint, error) {
	sum := sha256.Sum256([]byte(r.Original))
	return ValueFingerprint{Value: string(sum[:8]), KeyID: "bench"}, nil
}

type benchKeys struct{}

func (benchKeys) Current(context.Context, Scope) (KeyMaterial, error) {
	return KeyMaterial{ID: "bench", Bytes: make([]byte, 32)}, nil
}

// BenchmarkMaskingCorpus compares one cold request through the public API
// (Begin, Mask, Finish) with the same work done directly on maskcore: mask
// plus the observe-mode pass, default budget, no cache, no event sink.
//
//	go test . -run '^$' -bench BenchmarkMaskingCorpus -benchtime 5x -count 6
func BenchmarkMaskingCorpus(b *testing.B) {
	ctx := context.Background()
	p, err := Compile(ctx, PolicySpec{Budget: DefaultBudget()})
	if err != nil {
		b.Fatal(err)
	}
	e, err := New(p, Options{}, Dependencies{Keys: benchKeys{}})
	if err != nil {
		b.Fatal(err)
	}
	pp, err := Compile(ctx, PolicySpec{Budget: DefaultBudget(), Capture: CapturePolicy{MaxFindings: 1000}})
	if err != nil {
		b.Fatal(err)
	}
	prod, err := New(pp, Options{}, Dependencies{Keys: benchKeys{}, Events: discardSink{}, Fingerprinter: benchFingerprints{}})
	if err != nil {
		b.Fatal(err)
	}
	for _, kind := range []corpusKind{corpusCode, corpusLogs, corpusRussian} {
		for _, kib := range []int{100, 1600} {
			body := corpusRequest(kind, kib<<10)
			b.Run(fmt.Sprintf("api/%s/%dKiB", kind, kib), func(b *testing.B) {
				b.SetBytes(int64(len(body)))
				b.ReportAllocs()
				for b.Loop() {
					x := e.Begin(ctx, BeginRequest{Scope: Scope{Tenant: "t", Client: "c"}, Format: Claude, Operation: Generate, EndpointID: "anthropic-messages"}).Exchange
					r := x.Mask(ctx, Document{Format: Claude, Operation: Generate, Body: body})
					if r.Action != ForwardProtected || bytes.Contains(r.Body, []byte(canaryEmail)) {
						b.Fatalf("benchmark input did not pass masking: %+v", r.Fault)
					}
					x.Finish(ctx, Delivery{Outcome: DeliveryRejected})
				}
			})
			b.Run(fmt.Sprintf("prod/%s/%dKiB", kind, kib), func(b *testing.B) {
				// Production shape: event sink, fingerprints and metadata capture.
				b.SetBytes(int64(len(body)))
				b.ReportAllocs()
				for b.Loop() {
					x := prod.Begin(ctx, BeginRequest{Scope: Scope{Tenant: "t", Client: "c"}, Format: Claude, Operation: Generate, EndpointID: "anthropic-messages"}).Exchange
					if r := x.Mask(ctx, Document{Format: Claude, Operation: Generate, Body: body}); r.Action != ForwardProtected {
						b.Fatalf("benchmark input did not pass masking: %+v", r.Fault)
					}
					x.Finish(ctx, Delivery{Outcome: DeliveryRejected})
				}
			})
			b.Run(fmt.Sprintf("core/%s/%dKiB", kind, kib), func(b *testing.B) {
				b.SetBytes(int64(len(body)))
				b.ReportAllocs()
				measureCPU(b, func() {
					for b.Loop() {
						maskCore(b, ctx, p, body)
					}
				})
			})
		}
	}
}

// maskCore is the work of one request without the public API: mask plus
// the observe-mode pass on a fresh budget.
func maskCore(b testing.TB, ctx context.Context, p *Policy, body []byte) {
	limits := p.work.Limits(len(body))
	budget, _ := domain.NewWorkBudget(limits)
	t := maskcore.Turn{Key: domain.NewSessionKey([32]byte{}), Endpoint: "anthropic-messages", Budget: budget, RuleVersion: string(p.revision)}
	out, err := t.Mask(ctx, p.set.Engine, domain.Mask, domain.WireFormatClaude, body)
	if err != nil || bytes.Contains(out, []byte(canaryEmail)) {
		b.Fatal("benchmark input did not pass masking")
	}
	if _, err := t.ObserveRules(ctx, p.set.Engine.Observer(), domain.WireFormatClaude, body, limits); err != nil {
		b.Fatal(err)
	}
}

// BenchmarkExchangeOverhead isolates what the public API adds to the core
// per request: the metadata scan, the protected copy, its SHA-256 and the
// change comparison.
func BenchmarkExchangeOverhead(b *testing.B) {
	for _, kib := range []int{100, 1600} {
		body := corpusRequest(corpusLogs, kib<<10)
		b.Run(fmt.Sprintf("%dKiB", kib), func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			for b.Loop() {
				if _, err := readMeta(Claude, body); err != nil {
					b.Fatal(err)
				}
				out := bytes.Clone(body)
				_ = sha256.Sum256(out)
				_ = bytes.Clone(out)
				_ = bytes.Equal(out, body)
			}
		})
	}
}

// BenchmarkMaskingAliases exercises collision checks with the ordinary corpus
// findings; aliases/op counts their distinct display and canonical forms.
func BenchmarkMaskingAliases(b *testing.B) {
	ctx := context.Background()
	p, err := Compile(ctx, PolicySpec{Budget: DefaultBudget(), Layers: []Layer{aliasLayer(b)}})
	if err != nil {
		b.Fatal(err)
	}
	for _, kind := range []corpusKind{corpusCode, corpusLogs} {
		for _, kib := range []int{100, 1600} {
			body := corpusRequest(kind, kib<<10)
			b.Run(fmt.Sprintf("aliases/%s/%dKiB", kind, kib), func(b *testing.B) {
				b.SetBytes(int64(len(body)))
				b.ReportAllocs()
				var aliases int
				measureCPU(b, func() {
					for b.Loop() {
						limits := p.work.Limits(len(body))
						budget, _ := domain.NewWorkBudget(limits)
						turn := maskcore.Turn{Key: domain.NewSessionKey([32]byte{}), Endpoint: "anthropic-messages", Budget: budget, RuleVersion: string(p.revision), Masks: p.set.Masks}
						out, err := turn.Mask(ctx, p.set.Engine, domain.Mask, domain.WireFormatClaude, body)
						if err != nil || bytes.Contains(out, []byte(canaryEmail)) {
							b.Fatalf("benchmark input did not pass masking: %v", err)
						}
						aliases = len(turn.AliasForms())
						if aliases == 0 {
							b.Fatal("corpus produced no aliases")
						}
					}
				})
				b.ReportMetric(float64(aliases), "aliases/op")
			})
		}
	}
}

// BenchmarkMaskingManyAliases stresses collision checks with distinct aliases,
// rather than repeated occurrences of the same few values in the log corpus.
func BenchmarkMaskingManyAliases(b *testing.B) {
	ctx := context.Background()
	p, err := Compile(ctx, PolicySpec{Budget: DefaultBudget(), Layers: []Layer{aliasLayer(b)}})
	if err != nil {
		b.Fatal(err)
	}
	for _, emails := range []int{3000, 6000} {
		var text strings.Builder
		for i := range emails {
			fmt.Fprintf(&text, "owner=user%dqx@host%dzz.example.org\n", i, i)
		}
		padding := emails*307 - text.Len()
		text.WriteString(strings.Repeat("ordinary text padding\n", padding/22+1)[:padding])
		body := []byte(fmt.Sprintf(`{"model":"claude-test","max_tokens":1024,"messages":[{"role":"user","content":%q}]}`, text.String()))
		b.Run(fmt.Sprintf("%dAliases", emails*2), func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			measureCPU(b, func() {
				for b.Loop() {
					budget, _ := domain.NewWorkBudget(p.work.Limits(len(body)))
					turn := maskcore.Turn{Key: domain.NewSessionKey([32]byte{}), Endpoint: "anthropic-messages", Budget: budget, RuleVersion: string(p.revision), Masks: p.set.Masks}
					_, err := turn.Mask(ctx, p.set.Engine, domain.Mask, domain.WireFormatClaude, body)
					if err != nil {
						b.Fatal(err)
					}
					if got := len(turn.AliasForms()); got != emails*2 {
						b.Fatalf("got %d alias forms, want %d", got, emails*2)
					}
				}
			})
		})
	}
}

// aliasLayer switches every built-in rule that can alias to aliases.
func aliasLayer(tb testing.TB) Layer {
	tb.Helper()
	c, err := catalog.Load()
	if err != nil {
		tb.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("version: 4\nrules:\n")
	for _, r := range c.Rules {
		if r.AcceptsMaskMode(catalog.MaskAlias) && r.MaskMode() != catalog.MaskAlias {
			fmt.Fprintf(&b, "  - {id: %s, override: true, mask_mode: alias}\n", r.ID)
		}
	}
	return Layer{Name: "aliases.yaml", YAML: []byte(b.String())}
}
