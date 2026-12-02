package engine_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine"
)

// TestReviewRegressions turns the S9 review probes (S9-review-codex.md) into
// regression tests. Each name carries its finding ID.
func TestReviewRegressions(t *testing.T) {
	t.Run("B1_B2_B3_I1_text_is_masked", func(t *testing.T) {
		w := newWorld(t)
		for _, tc := range []struct {
			name   string
			format engine.Format
			body   string
		}{
			{"responses_hosted_item", engine.OpenAIResponses, `{"model":"m","input":[{"type":"code_interpreter_call","id":"c","container_id":"k","code":"print('` + email + `')","outputs":[{"type":"logs","logs":"` + email + `"}]}]}`},
			{"responses_shell_output", engine.OpenAIResponses, `{"model":"m","input":[{"type":"shell_call_output","call_id":"c","output":[{"stdout":"` + email + `","stderr":""}]}]}`},
			{"gemini_executable", engine.Gemini, `{"contents":[{"role":"model","parts":[{"executableCode":{"language":"PYTHON","code":"print('` + email + `')"}}]}]}`},
			{"gemini_result", engine.Gemini, `{"contents":[{"role":"model","parts":[{"codeExecutionResult":{"outcome":"OUTCOME_OK","output":"` + email + `"}}]}]}`},
			{"chat_legacy_function", engine.OpenAIChat, `{"messages":[{"role":"assistant","content":null,"function_call":{"name":"f","arguments":"{\"email\":\"` + email + `\"}"}}]}`},
			{"chat_refusal", engine.OpenAIChat, `{"messages":[{"role":"assistant","content":null,"refusal":"` + email + `"}]}`},
			{"claude_document_text", engine.Claude, `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"document","title":"t","source":{"type":"text","media_type":"text/plain","data":"` + email + `"}}]}]}`},
			{"claude_document_content", engine.Claude, `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"content","content":[{"type":"text","text":"` + email + `"}]}}]}]}`},
			{"claude_document_in_tool_result", engine.Claude, `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"x","content":[{"type":"document","source":{"type":"text","media_type":"text/plain","data":"` + email + `"}}]}]}]}`},
			{"claude_nested_text", engine.Claude, `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"x","content":[{"type":"text","text":"` + email + `"}]}]}]}`},
		} {
			r := w.begin(tc.format, false).Mask(bg, doc(tc.format, tc.body))
			if r.Fault != nil || r.Action != engine.ForwardProtected || !r.Coverage.Complete || bytes.Contains(r.Body, []byte(email)) {
				t.Errorf("%s: action=%v complete=%v fault=%v leaked=%v", tc.name, r.Action, r.Coverage.Complete, r.Fault, bytes.Contains(r.Body, []byte(email)))
			}
		}
	})
	t.Run("B1_B2_unknown_is_refused", func(t *testing.T) {
		w := newWorld(t)
		for format, body := range map[engine.Format]string{
			engine.OpenAIResponses: `{"model":"m","input":[{"type":"future_text","payload":"` + email + `"}]}`,
			engine.Gemini:          `{"contents":[{"parts":[{"futureText":"` + email + `"}]}]}`,
			engine.Claude:          `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"future","data":"` + email + `"}}]}]}`,
		} {
			r := w.begin(format, false).Mask(bg, doc(format, body))
			if r.Action != engine.Reject || r.Coverage.Complete || r.Body != nil {
				t.Errorf("%s accepted an unknown type: %+v", format, r)
			}
		}
	})
	t.Run("I2_observe_best_effort_by_default", func(t *testing.T) {
		spec := engine.PolicySpec{Builtins: mapFS(map[string]string{"o.yaml": observerCatalog}), Budget: engine.DefaultBudget()}
		spec.Budget.Candidates = engine.ScalingLimit{Base: 10, HardCap: 10}
		e, err := engine.New(compile(t, spec), engine.Options{}, engine.Dependencies{Keys: &keys{}})
		if err != nil {
			t.Fatal(err)
		}
		x := e.Begin(bg, engine.BeginRequest{Scope: scope, Format: engine.OpenAIChat, Operation: engine.Generate, EndpointID: "openai-chat"}).Exchange
		r := x.Mask(bg, doc(engine.OpenAIChat, chatRequest("INV-1 "+strings.Repeat("12 ", 40), false)))
		if r.Action != engine.ForwardProtected || r.Coverage.ObserveSkipped != 1 || !strings.HasPrefix(r.Coverage.Reason, "observe_skipped") {
			t.Fatalf("zero FailurePolicy rejected an observe exhaustion: %+v", r)
		}
	})
	t.Run("I3_buffered_sse_rollback_is_exact", func(t *testing.T) {
		w := newWorld(t)
		x, tok := w.streamedChat(email)
		body := chatFrame(0, "ok "+tok[0]) + chatFrame(0, "tail "+tok[0][:8])
		r := x.Restore(bg, sseInfo(engine.OpenAIChat), []byte(body))
		if r.Action != engine.PassUpstream || !r.Partial || string(r.Body) != body {
			t.Fatalf("buffered rollback: %v %q", r.Action, r.Body)
		}
	})
	t.Run("I3_single_push_rollback_is_exact", func(t *testing.T) {
		w := newWorld(t)
		x, tok := w.streamedChat(email)
		s := w.stream(x, sseInfo(engine.OpenAIChat))
		delivered := chatFrame(0, tok[0])
		first := s.Push(bg, []byte(delivered))
		if got := string(bytes.Join(first.Output, nil)); got != strings.ReplaceAll(delivered, tok[0], email) {
			t.Fatalf("first push: %q", got)
		}
		body := chatFrame(0, tok[0]) + "data: {bad}\n\n"
		r := s.Push(bg, []byte(body))
		if got := string(bytes.Join(r.Output, nil)); r.Action != engine.PassUpstream || got != body {
			t.Fatalf("same-push rollback: %v %q", r.Action, got)
		}
		s.Finish(bg, engine.StreamEnd{Kind: engine.CleanEOF})
		x.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded})
		if ev := w.sink.last(t, engine.EventFinish); ev.ResponseFindings != 2 {
			t.Fatalf("restorations: %d, want the two of the first push only", ev.ResponseFindings)
		}
	})
	t.Run("I4_partial_and_aborted_streams_keep_delivered_findings", func(t *testing.T) {
		w := newWorld(t)
		for _, end := range []func(*engine.Stream, *engine.Exchange){
			func(s *engine.Stream, _ *engine.Exchange) { s.Finish(bg, engine.StreamEnd{Kind: engine.CleanEOF}) },
			func(s *engine.Stream, _ *engine.Exchange) {
				s.Finish(bg, engine.StreamEnd{Kind: engine.UpstreamFailure})
			},
			func(s *engine.Stream, _ *engine.Exchange) {
				s.Finish(bg, engine.StreamEnd{Kind: engine.ClientCanceled})
			},
			func(*engine.Stream, *engine.Exchange) {}, // Exchange.Finish closes the open stream
		} {
			x, tok := w.streamedChat(email)
			s := w.stream(x, sseInfo(engine.OpenAIChat))
			first := s.Push(bg, []byte(chatFrame(0, tok[0])))
			s.Push(bg, []byte(chatFrame(0, tok[0][:8])))
			end(s, x)
			x.Finish(bg, engine.Delivery{Outcome: engine.DeliveryCanceled, WrittenBytes: uint64(len(bytes.Join(first.Output, nil))), WrittenBytesKnown: true})
			ev := w.sink.last(t, engine.EventFinish)
			if ev.ResponseFindings != 2 || len(ev.Findings) < 2 || !ev.Partial {
				t.Fatalf("delivered restorations lost: total=%d findings=%d partial=%v", ev.ResponseFindings, len(ev.Findings), ev.Partial)
			}
		}
		if _, publish, _ := w.store.counts(); publish != 0 {
			t.Fatal("partial stream published")
		}
	})
	t.Run("I5_samples_spend_the_policy_budget", func(t *testing.T) {
		w := newWorld(t)
		spec := w.spec
		spec.Budget.Candidates = engine.ScalingLimit{Base: 2, HardCap: 2}
		tight := compile(t, spec)
		text := strings.Repeat(email+" ", 10)
		for _, s := range []engine.FieldSample{{Text: text}, {Text: text, Mode: engine.SelectorOnlySample}} {
			res := w.eng.Evaluate(bg, tight, engine.EvaluationRequest{Kind: engine.EvaluateExamples, Examples: &engine.ExamplesRequest{Cases: []engine.ExampleCase{{Sample: &s}}}})
			if res.Accepted || res.Fault == nil || res.Fault.Code != engine.CodeWorkBudget {
				t.Fatalf("mode %d ignored the policy budget: %+v", s.Mode, res.Fault)
			}
			d := w.eng.Evaluate(bg, nil, engine.EvaluationRequest{Kind: engine.EvaluateDraft, Draft: &engine.DraftRequest{Draft: w.pol, Cases: []engine.EvaluationCase{{Sample: &s}}}})
			if !d.Accepted || d.Draft[0].Current[0].Coverage.Work.Candidates == 0 {
				t.Fatalf("mode %d reports no work: %+v", s.Mode, d.Fault)
			}
		}
	})
	t.Run("I6_split_keep_alive_is_no_progress", func(t *testing.T) {
		for _, eol := range []string{"\n\n", "\r\n\r\n"} {
			w := newWorld(t, withSpec(func(s *engine.PolicySpec) { s.Budget.StreamIdleTimeout = time.Second }))
			x, _ := w.streamedChat(email)
			s := w.stream(x, sseInfo(engine.OpenAIChat))
			aborted := false
			for range 5 {
				w.advance(400 * time.Millisecond)
				a := s.Push(bg, []byte(": keep-"))
				w.advance(400 * time.Millisecond)
				b := s.Push(bg, []byte("alive"+eol))
				if a.Action == engine.Abort || b.Action == engine.Abort {
					aborted = true
					break
				}
			}
			if !aborted {
				t.Fatalf("split keep-alives (%q) kept the stream alive", eol)
			}
		}
	})
	t.Run("I8_canceled_by_a_callback_refuses", func(t *testing.T) {
		ctx, cancel := context.WithCancel(bg)
		defer cancel()
		w := newWorld(t, withDeps(func(d *engine.Dependencies) { d.Fingerprinter = cancelingFP{cancel} }))
		x := w.begin(engine.OpenAIChat, false)
		r := x.Mask(ctx, doc(engine.OpenAIChat, chatRequest(email, false)))
		if r.Action != engine.Reject || r.Fault == nil || r.Body != nil || x.Body() != nil {
			t.Fatalf("canceled request forwarded: %+v", r)
		}
		slow := newWorld(t, withSpec(func(s *engine.PolicySpec) { s.Budget.MaskTimeout = 300 * time.Millisecond }),
			withDeps(func(d *engine.Dependencies) { d.Fingerprinter = sleepingFP{} }))
		r = slow.begin(engine.OpenAIChat, false).Mask(bg, doc(engine.OpenAIChat, chatRequest(email, false)))
		fault(t, r.Fault, engine.CodeDeadline)
	})
	t.Run("M1_memory_store_rejects_empty_keys", func(t *testing.T) {
		store, _ := engine.NewMemoryStore(engine.MemoryStoreOptions{MaxBytes: engine.DefaultMemoryStoreMaxBytes, TTL: time.Hour})
		for _, s := range []engine.Scope{{Client: "c", Backend: "b"}, {Tenant: "t", Backend: "b"}, {Tenant: "t", Client: "c"}} {
			if _, _, err := store.Load(bg, s, "r"); err == nil {
				t.Fatalf("load with scope %+v", s)
			}
		}
		if _, _, err := store.Load(bg, scope, ""); err == nil {
			t.Fatal("load without id")
		}
	})
}

type cancelingFP struct{ cancel context.CancelFunc }

func (f cancelingFP) Fingerprint(context.Context, engine.FingerprintRequest) (engine.ValueFingerprint, error) {
	f.cancel()
	return engine.ValueFingerprint{}, context.Canceled
}

type sleepingFP struct{}

func (sleepingFP) Fingerprint(ctx context.Context, _ engine.FingerprintRequest) (engine.ValueFingerprint, error) {
	<-ctx.Done()
	return engine.ValueFingerprint{}, ctx.Err()
}
