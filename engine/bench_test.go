package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/maskcore"
)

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
