package engine_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine"
)

// TestConformance is the implementation acceptance table of the contract:
// one executable scenario per requirement.
func TestConformance(t *testing.T) {
	cases := []struct {
		name, requirement string
		run               func(*testing.T)
	}{
		{"marker_split_every_byte", "Restore each marker split at every byte, including SSE, JSON escapes and UTF-8", markerSplitEveryByte},
		{"stream_lane_isolation", "Keep choice/tool lanes separate even with identical marker prefixes", streamLaneIsolation},
		{"request_budget_refusal", "All budget failures reject and upstream receives zero bytes", requestBudgetRefusal},
		{"scaling_saturation", "Scale only candidates/scan with ceil KiB and saturating arithmetic plus hard caps", scalingSaturation},
		{"measured_fast_matcher", "Fast-path verifier scans are charged; no accounting mode switch", measuredFastMatcher},
		{"cached_work_charges", "Cache hits charge actual hashing/output and replay logical work", cachedWorkCharges},
		{"hold_then_finish", "Hold differs from Abort; clean Finish flushes zero to many frames", holdThenFinish},
		{"finish_incomplete_marker", "Incomplete marker at EOF passes exact retained upstream bytes with Partial", finishIncompleteMarker},
		{"finish_idempotent", "Repeated Finish neither emits duplicate bytes nor publishes/renews twice", finishIdempotent},
		{"final_payload_before_eof", "Push payload accompanying Done before Finish", finalPayloadBeforeEOF},
		{"upstream_failure", "Pass retained upstream bytes, close transport without success EOF, and never publish child history", upstreamFailure},
		{"second_mask_forbidden", "Reject any second Mask, including after failed first attempt", secondMaskForbidden},
		{"body_digest_handoff", "Body is detached; digest is SHA-256 of protected bytes; executor never remasks", bodyDigestHandoff},
		{"format_mismatch", "Reject request mismatch; response identity mismatch aborts, recoverable parse failure passes upstream", formatMismatch},
		{"operation_mismatch", "Reject unsupported operations and mismatched Document.Operation", operationMismatch},
		{"auto_framing", "Auto handles bare JSON and raw SSE, bounds buffering and passes unrecognized upstream bytes unchanged", autoFraming},
		{"pending_limits", "Bound total pending bytes and frames across all stream lanes", pendingLimits},
		{"scope_isolation", "Equal response IDs in different tenant/client/backend credential scopes never share pairs", scopeIsolation},
		{"missing_parent", "A parent ID with unavailable/missing history rejects rather than silently starting fresh", missingParent},
		{"publish_identical", "Identical mappings are no-op without TTL renewal; conflicts fail atomically", publishIdentical},
		{"snapshot_ownership", "Load/Publish detach mutable slices; preserve alias groups and first provenance", snapshotOwnership},
		{"renew_unstored_child", "Renew only original parent after expiry; no child secrets; duplicate child ID is no-op", renewUnstoredChild},
		{"provider_retains", "ProviderRetains publishes a store:false response, without it nothing is published; Completion names what was published", providerRetains},
		{"provider_credentials", "A provider credential reaches the provider as sent, never a captured body or finding; block refuses it", providerCredentials},
		{"transport_continues", "Continues names the parent of a body without one; the body's own parent takes precedence", transportContinues},
		{"policy_pinning", "Reload affects later Begin only, including mode/style/budget/capture", policyPinning},
		{"coverage_unknown_fields", "Unknown potentially model-visible fields never get false Complete", coverageUnknownFields},
		{"observe_best_effort", "Observe exhaustion is counted without discarding completed masking", observeBestEffort},
		{"context_deadline", "Canceled/deadline contexts refuse at checkpoints and cleanup stays bounded", contextDeadline},
		{"idle_deadline", "Keep-alives do not extend stream idle timeout without useful progress", idleDeadline},
		{"capture_before_queue", "Filter and cap all four bodies and finding values before asynchronous handoff", captureBeforeQueue},
		{"audit_required", "Durable sink failure aborts/rejects and is not reported as successful delivery", auditRequired},
		{"evaluate_replay", "Compare two compiled policies over identical contextual fields", evaluateReplay},
		{"evaluate_examples", "Evaluate positive/negative examples without recompiling the full catalog", evaluateExamples},
		{"evaluate_draft", "Compare current and draft/alone rules over corpus without changing live policy", evaluateDraft},
		{"evaluate_private_copy", "Scan all member names/values including metadata, exempt issued aliases; faults are not clean", evaluatePrivateCopy},
		{"evaluate_editor", "Validate/expand patterns and expose named template/macro metadata", evaluateEditor},
		{"evaluate_no_side_effects", "No portal operation publishes/renews history or leaks uncaptured values", evaluateNoSideEffects},
		{"zero_and_unknown_actions", "Host refuses zero/unknown actions and any fault without forwarding input", zeroAndUnknownActions},
		{"concurrent_engine", "Concurrent Begin/Reload/Status/Close is race-free; Exchange internally serializes concurrent lifecycle calls", concurrentEngine},
		{"response_passthrough_exact", "Non-2xx/non-JSON and provider error/refusal return exact upstream bytes; rollback never duplicates emitted prefixes", responsePassthroughExact},
		{"response_passthrough_fault", "Only PassUpstream permits diagnostic Fault and output; cancellation/audit failure still Abort", responsePassthroughFault},
		{"deferred_backend", "Parentless Mask may precede binding; parent requires backend; different credential retry refuses", deferredBackend},
		{"observe_action", "Observe success is ForwardObserved, FieldsProtected=0; any failure Rejects", observeAction},
		{"coverage_configuration", "Provider fixtures tolerate extra scalar config, but unknown model-visible item types are uncovered", coverageConfiguration},
		{"evaluate_document_walker", "Replay/examples/backtest internally walk Document with Endpoint/Path/Key/Structure, including numeric structures and observer rules", evaluateDocumentWalker},
		{"evaluate_hit_snippet", "Hit snippet expands decoded context without foreign findings and enforces capture policy", evaluateHitSnippet},
		{"evaluate_full_editor", "Rule YAML flags/macros validate; capture names and all editor registries are returned", evaluateFullEditor},
		{"written_findings", "Known engine-output byte offset filters only fully delivered restorations; unknown remains unknown", writtenFindings},
		{"shadowed_totals", "Events preserve Shadowed and pre-truncation finding counts under bounded capture", shadowedTotals},
		{"verify_handoff", "Verify rejects mutation/format/operation mismatch without remasking", verifyHandoff},
		{"invalid_framing", "Zero FramingInvalid refuses; Auto requires explicit opt-in", invalidFraming},
		{"key_length", "Begin refuses marker material not exactly 32 bytes", keyLength},
		{"field_sample_context", "Draft/examples scan raw text with literal EndpointID/Path/Key, without synthetic protocol JSON", fieldSampleContext},
		{"field_sample_selector_only", "Explicit legacy mode bypasses contextual scopes but keeps selector/checks/budget; contextual input cannot silently choose it", fieldSampleSelectorOnly},
		{"field_sample_union", "Reject Document plus Sample and conflicting outer context; a nonnil empty-text Sample is valid", fieldSampleUnion},
		{"fingerprint_before_redaction", "Metadata/redacted findings get host-keyed fingerprints before originals are removed; sink never receives forbidden originals", fingerprintBeforeRedaction},
		{"fingerprint_unavailable", "Nil/failing callback marks fingerprint unknown without changing mask outcome or exposing callback errors", fingerprintUnavailable},
		{"request_timings", "Measure processing/mask/observe/cache with explicit unknowns, nested intervals and cache-hit semantics; repeated events are cumulative", requestTimings},
		{"capture_stage_totals", "Preserve measured stage byte totals before privacy/truncation; unvisited stage is unknown, empty is known zero", captureStageTotals},
		{"attempt_identity", "Events preserve host AttemptID across one lifecycle; never derive attempts from trace or event order", attemptIdentity},
		{"typed_diagnostics", "Editor and compile faults carry sanitized Code/Field/Rule/File/Detail/Message; absent locators stay absent", typedDiagnostics},
		{"control_policy_revision", "Control exposes only the source snapshot bound to the successfully compiled policy revision, never a failed reload candidate", controlPolicyRevision},
		{"json_array_document", "WireFormatJSON masks top-level JSON arrays in store operations while refusing primitives and refusing arrays for LLM formats", jsonArrayDocument},
	}
	if len(cases) != 64 {
		t.Fatalf("conformance table has %d scenarios, want 64", len(cases))
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Log(tc.requirement)
			tc.run(t)
		})
	}
}

func markerSplitEveryByte(t *testing.T) {
	for _, crlf := range []bool{false, true} {
		w := newWorld(t)
		_, tok := w.streamedChat(email)
		input := chatFrame(0, "привет \"q\"\t"+tok[0]+" ✓ готово") + chatEnd(0) + chatDone
		if crlf {
			input = strings.ReplaceAll(input, "\n", "\r\n")
		}
		want := strings.ReplaceAll(input, tok[0], email)
		for cut := 0; cut <= len(input); cut++ {
			x, tok2 := w.streamedChat(email)
			if tok2[0] != tok[0] {
				t.Fatal("markers differ for one key")
			}
			got, last := run(t, w.stream(x, sseInfo(engine.OpenAIChat)), input[:cut], input[cut:])
			if got != want || last.Action != engine.Deliver {
				t.Fatalf("crlf=%v cut %d: %q (%v)", crlf, cut, got, last.Action)
			}
		}
		// Byte by byte.
		x, _ := w.streamedChat(email)
		var chunks []string
		for i := range len(input) {
			chunks = append(chunks, input[i:i+1])
		}
		if got, _ := run(t, w.stream(x, sseInfo(engine.OpenAIChat)), chunks...); got != want {
			t.Fatalf("byte by byte: %q", got)
		}
	}
}

func streamLaneIsolation(t *testing.T) {
	w := newWorld(t)
	x, tok := w.streamedChat(email, email2)
	a, b := tok[0], tok[1]
	// The two markers share a prefix; each lane holds half of its own.
	input := chatFrame(0, "a="+a[:5]) + chatFrame(1, "b="+b[:5]) + chatFrame(1, b[5:]) + chatFrame(0, a[5:]) + chatEnd(0) + chatEnd(1) + chatDone
	got, _ := run(t, w.stream(x, sseInfo(engine.OpenAIChat)), input)
	if lanes := laneText(t, got); lanes[0] != "a="+email || lanes[1] != "b="+email2 {
		t.Fatalf("lanes mixed: %v", lanes)
	}
}

func requestBudgetRefusal(t *testing.T) {
	w := newWorld(t, withSpec(func(s *engine.PolicySpec) { s.Budget.Candidates = engine.ScalingLimit{Base: 2, HardCap: 2} }))
	x := w.begin(engine.OpenAIChat, false)
	dense := strings.Repeat("a"+email+" ", 20)
	r := x.Mask(bg, doc(engine.OpenAIChat, chatRequest(dense, false)))
	fault(t, r.Fault, engine.CodeWorkBudget)
	if r.Action != engine.Reject || r.Body != nil || r.Coverage.Complete || r.Fault.Reason != "max_candidates" {
		t.Fatalf("budget refusal forwarded: %+v", r)
	}
	if x.Body() != nil || x.Digest() != [32]byte{} {
		t.Fatal("refused exchange exposes a body")
	}
	o := x.Restore(bg, jsonInfo(engine.OpenAIChat), []byte(chatResponse("x")))
	if o.Action != engine.Abort {
		t.Fatal("refused exchange restored a response")
	}
}

func scalingSaturation(t *testing.T) {
	for _, bad := range []engine.ScalingLimit{{}, {Base: 0, HardCap: 5}, {Base: 5, HardCap: 4}, {Base: 1, HardCap: 1 << 63}} {
		spec := engine.PolicySpec{Budget: engine.DefaultBudget()}
		spec.Budget.ScanBytes = bad
		if _, err := engine.Compile(bg, spec); err == nil {
			t.Fatalf("invalid scaling limit %+v compiled", bad)
		}
	}
	body := chatRequest(strings.Repeat("x"+email+" ", 8), false)
	refused := newWorld(t, withSpec(func(s *engine.PolicySpec) { s.Budget.Candidates = engine.ScalingLimit{Base: 3, HardCap: 3} }))
	fault(t, refused.begin(engine.OpenAIChat, false).Mask(bg, doc(engine.OpenAIChat, body)).Fault, engine.CodeWorkBudget)
	// A per-KiB growth near the integer limit saturates at the cap.
	grows := newWorld(t, withSpec(func(s *engine.PolicySpec) {
		s.Budget.Candidates = engine.ScalingLimit{Base: 3, PerKiB: 1 << 61, HardCap: 1 << 62}
	}))
	grows.mask(grows.begin(engine.OpenAIChat, false), engine.OpenAIChat, body)
	// The whole body counts in ceil KiB: a 1-byte-over body gets two KiB.
	small := chatRequest("##"+email+"##", false)
	padded := chatRequest("##"+email+"##"+strings.Repeat(" ", 1025-len(small)), false)
	exact := chatRequest("##"+email+"##"+strings.Repeat(" ", 1024-len(small)), false)
	if len(padded) != 1025 || len(exact) != 1024 {
		t.Fatalf("padding %d", len(padded))
	}
	scaled := newWorld(t, withSpec(func(s *engine.PolicySpec) {
		s.Budget.Candidates = engine.ScalingLimit{Base: 1, PerKiB: 8, HardCap: 1000}
	}))
	fault(t, scaled.begin(engine.OpenAIChat, false).Mask(bg, doc(engine.OpenAIChat, exact)).Fault, engine.CodeWorkBudget)
	scaled.mask(scaled.begin(engine.OpenAIChat, false), engine.OpenAIChat, padded)
	capped := newWorld(t, withSpec(func(s *engine.PolicySpec) {
		s.Budget.Candidates = engine.ScalingLimit{Base: 1, PerKiB: 8, HardCap: 9}
	}))
	fault(t, capped.begin(engine.OpenAIChat, false).Mask(bg, doc(engine.OpenAIChat, padded)).Fault, engine.CodeWorkBudget)
}

func measuredFastMatcher(t *testing.T) {
	w := newWorld(t)
	r := w.mask(w.begin(engine.OpenAIChat, false), engine.OpenAIChat, chatRequest("mail "+email, false))
	if r.Coverage.Work.ScanBytes == 0 || r.Coverage.Work.Candidates == 0 || r.Coverage.Work.Occurrences == 0 || r.Coverage.Work.OutputBytes == 0 {
		t.Fatalf("work not measured: %+v", r.Coverage.Work)
	}
	tight := newWorld(t, withSpec(func(s *engine.PolicySpec) {
		s.Budget.ScanBytes = engine.ScalingLimit{Base: r.Coverage.Work.ScanBytes / 2, HardCap: r.Coverage.Work.ScanBytes / 2}
	}))
	f := tight.begin(engine.OpenAIChat, false).Mask(bg, doc(engine.OpenAIChat, chatRequest("mail "+email, false))).Fault
	fault(t, f, engine.CodeWorkBudget)
	if f.Reason != "max_scan_bytes" {
		t.Fatalf("scan budget reason %q", f.Reason)
	}
}

func cachedWorkCharges(t *testing.T) {
	w := newWorld(t, withCache())
	body := `{"model":"m","max_tokens":10,"messages":[{"role":"user","content":"one ` + email + `"},{"role":"assistant","content":"ok"}]}`
	first := w.mask(w.begin(engine.Claude, false), engine.Claude, body)
	second := w.mask(w.begin(engine.Claude, false), engine.Claude, body)
	if !bytes.Equal(first.Body, second.Body) {
		t.Fatal("cached masking changed the output")
	}
	a, b := first.Coverage.Work, second.Coverage.Work
	if b.ItemHashBytes == 0 || b.Candidates != a.Candidates || b.Occurrences != a.Occurrences || b.OutputBytes != a.OutputBytes {
		t.Fatalf("cache replay charges: first %+v second %+v", a, b)
	}
	if b.ScanBytes >= a.ScanBytes {
		t.Fatalf("a cache hit must not charge physical scans again: %d >= %d", b.ScanBytes, a.ScanBytes)
	}
	ev := w.sink.last(t, engine.EventRequest)
	if ev.Timing.CacheHit == nil || !*ev.Timing.CacheHit {
		t.Fatalf("second request did not hit: %+v", ev.Timing)
	}
}

func holdThenFinish(t *testing.T) {
	w := newWorld(t)
	x, tok := w.streamedChat(email)
	s := w.stream(x, sseInfo(engine.OpenAIChat))
	frame := chatFrame(0, "to "+tok[0])
	r := s.Push(bg, []byte(frame[:10]))
	if r.Action != engine.Hold || r.Action == engine.Abort || len(r.Output) != 0 || r.Fault != nil || r.PendingBytes == 0 {
		t.Fatalf("partial frame: %+v", r)
	}
	r = s.Push(bg, []byte(frame[10:]+chatEnd(0)+chatDone))
	if r.Action != engine.Deliver || len(r.Output) == 0 {
		t.Fatalf("complete frames: %+v", r)
	}
	end := s.Finish(bg, engine.StreamEnd{Kind: engine.CleanEOF})
	if end.Action != engine.Deliver || len(end.Output) != 0 || end.Fault != nil {
		t.Fatalf("clean finish without tail: %+v", end)
	}
	// A held marker is flushed by the end of its lane.
	x2, _ := w.streamedChat(email)
	s2 := w.stream(x2, sseInfo(engine.OpenAIChat))
	if r := s2.Push(bg, []byte(chatFrame(0, tok[0][:6]))); r.Action != engine.Hold {
		t.Fatalf("held marker: %+v", r)
	}
	s2.Push(bg, []byte(chatFrame(0, tok[0][6:])+chatEnd(0)))
	tail := s2.Finish(bg, engine.StreamEnd{Kind: engine.CleanEOF})
	if tail.Action != engine.Deliver {
		t.Fatalf("tail: %+v", tail)
	}
}

func finishIncompleteMarker(t *testing.T) {
	w := newWorld(t)
	x, tok := w.streamedChat(email)
	held := chatFrame(0, " and "+tok[0][:8])
	input := chatFrame(0, "ok "+tok[0]) + held
	got, last := run(t, w.stream(x, sseInfo(engine.OpenAIChat)), input)
	if last.Action != engine.PassUpstream || !last.Partial || got != chatFrame(0, "ok "+email)+held {
		t.Fatalf("incomplete marker at EOF: %v %q", last.Action, got)
	}
	if c := x.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded}); !c.Done {
		t.Fatal(c.Fault)
	}
	if ev := w.sink.last(t, engine.EventFinish); !ev.Partial {
		t.Fatal("finish event must be partial")
	}
}

func finishIdempotent(t *testing.T) {
	w := newWorld(t)
	x := w.begin(engine.Claude, true)
	r := w.mask(x, engine.Claude, claudeRequest("##"+email+"##", `{"type":"create"}`))
	tok := tokens(t, r.Body, email)
	s := w.stream(x, sseInfo(engine.Claude))
	got, _ := run(t, s, claudeStream("msg_1", "hi "+tok[0]))
	if !strings.Contains(got, email) {
		t.Fatal(got)
	}
	again := s.Finish(bg, engine.StreamEnd{Kind: engine.CleanEOF})
	if len(again.Output) != 0 || again.Action != engine.Deliver {
		t.Fatalf("repeated stream finish: %+v", again)
	}
	c1 := x.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded})
	c2 := x.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded})
	if !c1.Done || c1 != c2 {
		t.Fatalf("finish: %+v %+v", c1, c2)
	}
	if _, publish, renews := w.store.counts(); publish != 1 || renews != 0 {
		t.Fatalf("published %d times, renewed %d", publish, renews)
	}
	finishes := 0
	for _, e := range w.sink.all() {
		if e.Kind == engine.EventFinish {
			finishes++
		}
	}
	if finishes != 1 {
		t.Fatalf("%d finish events", finishes)
	}
}

func finalPayloadBeforeEOF(t *testing.T) {
	w := newWorld(t)
	x := w.begin(engine.Claude, true)
	r := w.mask(x, engine.Claude, claudeRequest("##"+email+"##", `{"type":"create"}`))
	tok := tokens(t, r.Body, email)
	s := w.stream(x, sseInfo(engine.Claude))
	full := claudeStream("msg_9", "x "+tok[0])
	// The final chunk carries the terminal event; it is pushed before Finish.
	cut := strings.Index(full, "event: message_stop")
	var out strings.Builder
	for _, chunk := range []string{full[:cut], full[cut:]} {
		for _, f := range s.Push(bg, []byte(chunk)).Output {
			out.Write(f)
		}
	}
	end := s.Finish(bg, engine.StreamEnd{Kind: engine.CleanEOF})
	for _, f := range end.Output {
		out.Write(f)
	}
	if end.Action != engine.Deliver || out.String() != strings.ReplaceAll(full, tok[0], email) {
		t.Fatalf("%v %q", end.Action, out.String())
	}
	x.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded})
	snap, ok, err := w.store.Load(bg, scope, "msg_9")
	if err != nil || !ok || len(snap.Pairs) == 0 {
		t.Fatal("completed stream was not published")
	}
}

func upstreamFailure(t *testing.T) {
	w := newWorld(t)
	x := w.begin(engine.Claude, true)
	r := w.mask(x, engine.Claude, claudeRequest("##"+email+"##", `{"type":"create"}`))
	tok := tokens(t, r.Body, email)
	full := claudeStream("msg_2", "a "+tok[0][:7], tok[0][7:])
	cut := strings.Index(full, tok[0][7:]) - 20
	s := w.stream(x, sseInfo(engine.Claude))
	var out strings.Builder
	for _, f := range s.Push(bg, []byte(full[:cut])).Output {
		out.Write(f)
	}
	end := s.Finish(bg, engine.StreamEnd{Kind: engine.UpstreamFailure})
	for _, f := range end.Output {
		out.Write(f)
	}
	if end.Action != engine.PassUpstream || !end.Partial || end.Fault == nil || out.String() != full[:cut] {
		t.Fatalf("upstream failure: %+v %q", end, out.String())
	}
	if strings.Contains(out.String(), "message_stop") {
		t.Fatal("synthesized a successful end")
	}
	x.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded})
	if _, publish, _ := w.store.counts(); publish != 0 {
		t.Fatal("broken stream published history")
	}
}

func secondMaskForbidden(t *testing.T) {
	w := newWorld(t)
	x := w.begin(engine.OpenAIChat, false)
	first := w.mask(x, engine.OpenAIChat, chatRequest(email, false))
	r := x.Mask(bg, doc(engine.OpenAIChat, string(first.Body)))
	fault(t, r.Fault, engine.CodeInvalidState)
	if r.Body != nil || r.Action != engine.Reject {
		t.Fatal("second mask returned a body")
	}
	// A second Mask is terminal: the earlier protected body is no longer
	// handed over, verified or restored.
	if x.Body() != nil || x.Digest() != [32]byte{} {
		t.Fatal("terminal exchange still hands over its body")
	}
	fault(t, x.Verify(bg, doc(engine.OpenAIChat, string(first.Body))).Fault, engine.CodeInvalidState)
	if o := x.Restore(bg, jsonInfo(engine.OpenAIChat), []byte(chatResponse("x"))); o.Action != engine.Abort {
		t.Fatal("terminal exchange restored")
	}
	if x.StartStream(bg, sseInfo(engine.OpenAIChat)).Stream != nil {
		t.Fatal("terminal exchange streamed")
	}
	if c := x.Finish(bg, engine.Delivery{Outcome: engine.DeliveryRejected}); !c.Done {
		t.Fatalf("cleanup: %+v", c.Fault)
	}
	y := w.begin(engine.OpenAIChat, false)
	fault(t, y.Mask(bg, doc(engine.Claude, chatRequest(email, false))).Fault, engine.CodeFormatMismatch)
	fault(t, y.Mask(bg, doc(engine.OpenAIChat, chatRequest(email, false))).Fault, engine.CodeInvalidState)
}

func bodyDigestHandoff(t *testing.T) {
	w := newWorld(t)
	x := w.begin(engine.OpenAIChat, false)
	r := w.mask(x, engine.OpenAIChat, chatRequest(email, false))
	body := x.Body()
	if !bytes.Equal(body, r.Body) || x.Digest() != sha256.Sum256(r.Body) {
		t.Fatal("body or digest differs from the mask result")
	}
	body[0], r.Body[1] = 'X', 'Y'
	if x.Body()[0] == 'X' || x.Body()[1] == 'Y' {
		t.Fatal("returned bodies are not detached")
	}
	if v := x.Verify(bg, doc(engine.OpenAIChat, string(x.Body()))); !v.Verified || v.Fault != nil {
		t.Fatalf("verify: %+v", v)
	}
	if w.sink.last(t, engine.EventRequest).RequestFindings == 0 {
		t.Fatal("no findings")
	}
}

func formatMismatch(t *testing.T) {
	w := newWorld(t)
	x := w.begin(engine.OpenAIChat, false)
	fault(t, x.Mask(bg, doc(engine.Gemini, chatRequest(email, false))).Fault, engine.CodeFormatMismatch)
	y := w.begin(engine.OpenAIChat, false)
	w.mask(y, engine.OpenAIChat, chatRequest(email, false))
	o := y.Restore(bg, jsonInfo(engine.Claude), []byte(chatResponse("x")))
	fault(t, o.Fault, engine.CodeFormatMismatch)
	if o.Action != engine.Abort || o.Body != nil {
		t.Fatal("identity mismatch must abort")
	}
	z := w.begin(engine.OpenAIChat, false)
	w.mask(z, engine.OpenAIChat, chatRequest(email, false))
	broken := []byte(`{"choices":[{"index":0,"message":{"content":`)
	o = z.Restore(bg, jsonInfo(engine.OpenAIChat), broken)
	if o.Action != engine.PassUpstream || !o.Partial || !bytes.Equal(o.Body, broken) || o.Fault == nil {
		t.Fatalf("parse failure: %+v", o)
	}
}

func operationMismatch(t *testing.T) {
	w := newWorld(t)
	b := w.eng.Begin(bg, engine.BeginRequest{Scope: scope, Format: engine.Claude, Operation: "translate", EndpointID: "x"})
	fault(t, b.Fault, engine.CodeInvalidInput)
	x := w.beginWith(engine.BeginRequest{Format: engine.Claude, Operation: engine.CountTokens})
	r := x.Mask(bg, engine.Document{Format: engine.Claude, Operation: engine.Generate, Body: []byte(claudeRequest(email, ""))})
	fault(t, r.Fault, engine.CodeOperationMismatch)
	y := w.beginWith(engine.BeginRequest{Format: engine.Claude, Operation: engine.CountTokens})
	m := y.Mask(bg, engine.Document{Format: engine.Claude, Operation: engine.CountTokens, Body: []byte(`{"model":"m","messages":[{"role":"user","content":"` + email + `"}]}`)})
	if m.Fault != nil || bytes.Contains(m.Body, []byte(email)) {
		t.Fatalf("count tokens: %+v", m)
	}
	o := y.Restore(bg, jsonInfo(engine.Claude), []byte(`{"input_tokens":12}`))
	if o.Action != engine.Deliver || string(o.Body) != `{"input_tokens":12}` {
		t.Fatalf("count tokens response: %+v", o)
	}
}

func autoFraming(t *testing.T) {
	w := newWorld(t)
	auto := engine.ResponseInfo{Format: engine.OpenAIChat, StatusCode: 200, Framing: engine.Auto, MediaType: "text/event-stream"}
	x, tok := w.streamedChat(email)
	frame := chatFrame(0, tok[0]) + chatEnd(0) + chatDone
	if got, _ := run(t, w.stream(x, auto), "\n", frame); got != "\n"+strings.ReplaceAll(frame, tok[0], email) {
		t.Fatalf("auto sse: %q", got)
	}
	x, _ = w.streamedChat(email)
	bare := `{"choices":[{"index":0,"delta":{"content":` + quote(tok[0]) + `}}]}`
	if got, _ := run(t, w.stream(x, auto), bare, `{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`); !strings.Contains(got, email) {
		t.Fatalf("auto bare json: %q", got)
	}
	x, _ = w.streamedChat(email)
	got, last := run(t, w.stream(x, auto), "<html>"+tok[0])
	if got != "<html>"+tok[0] || last.Action != engine.PassUpstream || !last.Partial {
		t.Fatalf("unrecognized input: %q %v", got, last.Action)
	}
	small := newWorld(t, withSpec(func(s *engine.PolicySpec) { s.Budget.MaxPendingStreamBytes = 4 }))
	x, _ = small.streamedChat(email)
	s := small.stream(x, auto)
	if r := s.Push(bg, []byte("   ")); r.Action != engine.Hold {
		t.Fatalf("whitespace: %+v", r)
	}
	if r := s.Push(bg, []byte("     ")); r.Action != engine.PassUpstream || string(bytes.Join(r.Output, nil)) != "        " {
		t.Fatalf("bounded detection: %+v", r)
	}
}

func pendingLimits(t *testing.T) {
	w := newWorld(t, withSpec(func(s *engine.PolicySpec) { s.Budget.MaxPendingFrames = 2 }))
	x, tok := w.streamedChat(email, email2)
	// Two lanes hold one frame each; the third held frame crosses the limit.
	input := chatFrame(0, tok[0][:5]) + chatFrame(1, tok[1][:5]) + chatFrame(0, "x") + chatFrame(1, tok[1][5:]) + chatEnd(0) + chatEnd(1)
	got, last := run(t, w.stream(x, sseInfo(engine.OpenAIChat)), input)
	if got != input || last.Action != engine.PassUpstream {
		t.Fatalf("frame limit: %v %q", last.Action, got)
	}
	b := newWorld(t, withSpec(func(s *engine.PolicySpec) { s.Budget.MaxPendingStreamBytes = 64 }))
	x, tok = b.streamedChat(email)
	big := chatFrame(0, strings.Repeat("z", 100)+tok[0])
	s := b.stream(x, sseInfo(engine.OpenAIChat))
	r := s.Push(bg, []byte(big))
	if r.Action != engine.PassUpstream || string(bytes.Join(r.Output, nil)) != big || r.Fault == nil {
		t.Fatalf("byte limit: %+v", r)
	}
	if r = s.Push(bg, []byte(chatDone)); r.Action != engine.PassUpstream || r.Fault != nil || string(bytes.Join(r.Output, nil)) != chatDone {
		t.Fatalf("pass-through continues: %+v", r)
	}
}

func publishResponses(t *testing.T, w *world, s engine.Scope, id, text string) string {
	t.Helper()
	x := w.beginWith(engine.BeginRequest{Scope: s, Format: engine.OpenAIResponses})
	r := w.mask(x, engine.OpenAIResponses, responsesRequest("##"+text+"##", ""))
	tok := tokens(t, r.Body, text)
	o := x.Restore(bg, jsonInfo(engine.OpenAIResponses), []byte(responsesResponse(id, "ok "+tok[0])))
	if o.Action != engine.Deliver || !bytes.Contains(o.Body, []byte(text)) {
		t.Fatalf("restore: %+v", o)
	}
	if c := x.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded}); !c.Done {
		t.Fatalf("finish: %+v", c.Fault)
	}
	return tok[0]
}

func scopeIsolation(t *testing.T) {
	w := newWorld(t)
	tok := publishResponses(t, w, scope, "resp_1", email)
	for _, other := range []engine.Scope{{"t", "c", "b2"}, {"t", "c2", "b"}, {"t2", "c", "b"}} {
		x := w.beginWith(engine.BeginRequest{Scope: other, Format: engine.OpenAIResponses})
		r := x.Mask(bg, doc(engine.OpenAIResponses, responsesRequest("again", "resp_1")))
		fault(t, r.Fault, engine.CodeMissingParent)
	}
	x := w.beginWith(engine.BeginRequest{Format: engine.OpenAIResponses})
	w.mask(x, engine.OpenAIResponses, responsesRequest("again", "resp_1"))
	o := x.Restore(bg, jsonInfo(engine.OpenAIResponses), []byte(responsesResponse("resp_2", "was "+tok)))
	if !bytes.Contains(o.Body, []byte(email)) {
		t.Fatal("same scope continuation did not restore the parent's marker")
	}
}

func missingParent(t *testing.T) {
	w := newWorld(t)
	x := w.begin(engine.OpenAIResponses, false)
	fault(t, x.Mask(bg, doc(engine.OpenAIResponses, responsesRequest("hi", "resp_unknown"))).Fault, engine.CodeMissingParent)
	w.store.err = errors.New("disk on fire")
	y := w.begin(engine.OpenAIResponses, false)
	f := y.Mask(bg, doc(engine.OpenAIResponses, responsesRequest("hi", "resp_unknown"))).Fault
	fault(t, f, engine.CodeHistory)
	if strings.Contains(f.Reason, "fire") {
		t.Fatal("dependency error leaked")
	}
	none := newWorld(t, withDeps(func(d *engine.Dependencies) { d.State = nil }))
	fault(t, none.begin(engine.OpenAIResponses, false).Mask(bg, doc(engine.OpenAIResponses, responsesRequest("hi", "resp_1"))).Fault, engine.CodeMissingParent)
}

func pair(marker, original string) engine.ReplacementPair {
	return engine.ReplacementPair{Marker: marker, Original: original, Source: engine.PairSource{RuleID: "r", Origin: engine.Origin{ExchangeID: "e1"}}}
}

func publishIdentical(t *testing.T) {
	now := time.Unix(0, 0)
	store, _ := engine.NewMemoryStore(engine.MemoryStoreOptions{MaxBytes: engine.DefaultMemoryStoreMaxBytes, TTL: time.Hour, Clock: func() time.Time { return now }})
	snap := engine.StateSnapshot{Pairs: []engine.ReplacementPair{pair("M1", "secret")}}
	if err := store.Publish(bg, scope, "r1", snap); err != nil {
		t.Fatal(err)
	}
	now = now.Add(50 * time.Minute)
	if err := store.Publish(bg, scope, "r1", snap); err != nil {
		t.Fatal("identical republish must be a no-op")
	}
	conflict := engine.StateSnapshot{Pairs: []engine.ReplacementPair{pair("M1", "other")}}
	if err := store.Publish(bg, scope, "r1", conflict); err == nil {
		t.Fatal("conflicting publish accepted")
	}
	got, ok, _ := store.Load(bg, scope, "r1")
	if !ok || got.Pairs[0].Original != "secret" {
		t.Fatal("conflict changed the snapshot")
	}
	now = now.Add(11 * time.Minute)
	if _, ok, _ := store.Load(bg, scope, "r1"); ok {
		t.Fatal("identical publish renewed the TTL")
	}
	// A clean response is a known parent with no mapping.
	if err := store.Publish(bg, scope, "r2", engine.StateSnapshot{}); err != nil {
		t.Fatal(err)
	}
	if got, ok, _ := store.Load(bg, scope, "r2"); !ok || len(got.Pairs) != 0 || got.ChainID == "" {
		t.Fatal("empty publish did not record a known parent", got, ok)
	}
}

func snapshotOwnership(t *testing.T) {
	store, _ := engine.NewMemoryStore(engine.MemoryStoreOptions{MaxBytes: engine.DefaultMemoryStoreMaxBytes, TTL: time.Hour})
	pairs := []engine.ReplacementPair{
		pair("M1", "secret"),
		{Marker: "Alice", Original: "Bob", AliasType: "person_name", Group: "Alice", Source: engine.PairSource{RuleID: "name", Origin: engine.Origin{ExchangeID: "e1", OccurrenceID: "q1"}}},
		{Marker: "Alices", Original: "Bobs", AliasType: "person_name", Group: "Alice"},
	}
	in := engine.StateSnapshot{ChainID: "c1", Pairs: pairs}
	if err := store.Publish(bg, scope, "r1", in); err != nil {
		t.Fatal(err)
	}
	in.Pairs[0].Original = "mutated"
	a, _, _ := store.Load(bg, scope, "r1")
	a.Pairs[0].Original = "changed"
	b, ok, _ := store.Load(bg, scope, "r1")
	if !ok || b.ChainID != "c1" || len(b.Pairs) != 3 {
		t.Fatalf("load: %+v", b)
	}
	for _, p := range b.Pairs {
		switch p.Marker {
		case "M1":
			if p.Original != "secret" || p.Source.RuleID != "r" {
				t.Fatalf("detached copy changed: %+v", p)
			}
		case "Alice", "Alices":
			if p.Group != "Alice" || p.AliasType != "person_name" {
				t.Fatalf("alias group lost: %+v", p)
			}
		}
	}
	bad := engine.StateSnapshot{Pairs: []engine.ReplacementPair{pair("M1", "a"), pair("M1", "b")}}
	if err := store.Publish(bg, scope, "r3", bad); err == nil {
		t.Fatal("duplicate markers accepted")
	}
}

func renewUnstoredChild(t *testing.T) {
	now := time.Unix(0, 0)
	store, _ := engine.NewMemoryStore(engine.MemoryStoreOptions{MaxBytes: engine.DefaultMemoryStoreMaxBytes, TTL: time.Hour, Clock: func() time.Time { return now }})
	parent := engine.StateSnapshot{ChainID: "c1", Pairs: []engine.ReplacementPair{pair("M1", "secret")}}
	if err := store.Publish(bg, scope, "p", parent); err != nil {
		t.Fatal(err)
	}
	loaded, _, _ := store.Load(bg, scope, "p")
	now = now.Add(2 * time.Hour)
	store.Prune()
	if _, ok, _ := store.Load(bg, scope, "p"); ok {
		t.Fatal("expired chain still loads")
	}
	if err := store.Renew(bg, scope, "p", "child", loaded); err != nil {
		t.Fatal(err)
	}
	if got, ok, _ := store.Load(bg, scope, "p"); !ok || got.Pairs[0].Original != "secret" {
		t.Fatal("renew did not restore the parent")
	}
	if _, ok, _ := store.Load(bg, scope, "child"); ok {
		t.Fatal("renew stored the child")
	}
	now = now.Add(50 * time.Minute)
	if err := store.Renew(bg, scope, "p", "child", loaded); err != nil {
		t.Fatal(err)
	}
	now = now.Add(11 * time.Minute)
	if _, ok, _ := store.Load(bg, scope, "p"); ok {
		t.Fatal("duplicate renew extended the TTL")
	}
	// Through the engine: a store:false continuation renews its parent.
	w := newWorld(t)
	tok := publishResponses(t, w, scope, "resp_p", email)
	x := w.begin(engine.OpenAIResponses, false)
	w.mask(x, engine.OpenAIResponses, `{"model":"m","store":false,"previous_response_id":"resp_p","input":"##`+email2+`##"}`)
	x.Restore(bg, jsonInfo(engine.OpenAIResponses), []byte(responsesResponse("resp_c", tok)))
	x.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded})
	if _, _, renews := w.store.counts(); renews != 1 {
		t.Fatalf("renews %d", renews)
	}
	if _, ok, _ := w.store.Load(bg, scope, "resp_c"); ok {
		t.Fatal("unstored child published")
	}
}

func providerRetains(t *testing.T) {
	for _, retains := range []bool{false, true} {
		w := newWorld(t)
		x := w.beginWith(engine.BeginRequest{Format: engine.OpenAIResponses, Streaming: true, ProviderRetains: retains})
		r := w.mask(x, engine.OpenAIResponses, `{"model":"m","store":false,"input":"##`+email+`##"}`)
		tok := tokens(t, r.Body, email)
		s := w.stream(x, jsonInfo(engine.OpenAIResponses))
		done := `{"type":"response.completed","response":{"id":"resp_w","status":"completed","output":[]}}`
		if out, res := run(t, s, `{"type":"response.output_text.delta","item_id":"i","output_index":0,"content_index":0,"delta":`+quote(tok[0])+`}`, done); res.Action != engine.Deliver || !strings.Contains(out, email) {
			t.Fatalf("stream: %+v %s", res, out)
		}
		c := x.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded})
		// Completed names the response whether or not it was published.
		if _, ok, _ := w.store.Load(bg, scope, "resp_w"); ok != retains || (c.ResponseID == "resp_w") != retains || c.Completed != "resp_w" {
			t.Fatalf("retains %v: published %v, completion %+v", retains, ok, c)
		}
	}
}

func transportContinues(t *testing.T) {
	w := newWorld(t)
	first := w.beginWith(engine.BeginRequest{Format: engine.OpenAIResponses, Streaming: true, ProviderRetains: true})
	tok := tokens(t, w.mask(first, engine.OpenAIResponses, `{"model":"m","input":"##`+email+`##"}`).Body, email)
	done := `{"type":"response.completed","response":{"id":"resp_a","status":"completed","output":[]}}`
	run(t, w.stream(first, jsonInfo(engine.OpenAIResponses)), done)
	if c := first.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded}); c.ResponseID != "resp_a" {
		t.Fatalf("first: %+v", c)
	}
	delta := `{"type":"response.output_text.delta","item_id":"i","output_index":0,"content_index":0,"delta":` + quote(tok[0]) + `}`
	for _, tc := range []struct {
		continues, body string
		restored        bool
	}{
		{"resp_a", `{"model":"m","input":"more"}`, true},
		{"", `{"model":"m","input":"more"}`, false},
		{"resp_missing", `{"model":"m","previous_response_id":"resp_a","input":"more"}`, true},
	} {
		x := w.beginWith(engine.BeginRequest{Format: engine.OpenAIResponses, Streaming: true, ProviderRetains: true, Continues: tc.continues})
		w.mask(x, engine.OpenAIResponses, tc.body)
		out, _ := run(t, w.stream(x, jsonInfo(engine.OpenAIResponses)), delta, done)
		if strings.Contains(out, email) != tc.restored {
			t.Fatalf("continues %q, body %s: restored %v: %s", tc.continues, tc.body, !tc.restored, out)
		}
		x.Finish(bg, engine.Delivery{Outcome: engine.DeliveryCanceled})
	}
}

func policyPinning(t *testing.T) {
	w := newWorld(t)
	pinned := w.begin(engine.OpenAIChat, false)
	spec := w.spec
	spec.Mode = engine.RedactMode
	spec.Budget.Candidates = engine.ScalingLimit{Base: 1, HardCap: 1}
	redact := compile(t, spec)
	if err := w.eng.Reload(bg, redact); err != nil {
		t.Fatal(err)
	}
	r := w.mask(pinned, engine.OpenAIChat, chatRequest("##"+email+"##", false))
	if pinned.Revision() != w.pol.Revision() || !bytes.Contains(r.Body, []byte("dlp:")) {
		t.Fatalf("pinned exchange used the reloaded policy: %s", r.Body)
	}
	later := w.begin(engine.OpenAIChat, false)
	if later.Revision() != redact.Revision() || later.Revision() == pinned.Revision() {
		t.Fatal("later exchange did not pick the reloaded policy")
	}
	fault(t, later.Mask(bg, doc(engine.OpenAIChat, chatRequest(email+" "+email2, false))).Fault, engine.CodeWorkBudget)
}

func coverageUnknownFields(t *testing.T) {
	w := newWorld(t)
	for _, tc := range []struct {
		format engine.Format
		body   string
	}{
		{engine.OpenAIChat, `{"model":"m","messages":[{"role":"user","content":[{"type":"mystery","data":"` + email + `"}]}]}`},
		{engine.OpenAIChat, `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"hi"},{"type":"hologram","text":"` + email + `"}]}]}`},
		{engine.OpenAIResponses, `{"model":"m","input":[{"type":"future_text","payload":"` + email + `"}]}`},
		{engine.OpenAIResponses, `{"model":"m","input":[{"role":"user","content":[{"type":"future_part","text":"` + email + `"}]}]}`},
		{engine.Claude, `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"future_block","text":"` + email + `"}]}]}`},
		{engine.Gemini, `{"contents":[{"role":"user","parts":[{"futureText":"` + email + `"}]}]}`},
	} {
		r := w.begin(tc.format, false).Mask(bg, doc(tc.format, tc.body))
		if r.Action != engine.Reject || r.Coverage.Complete || r.Body != nil {
			t.Fatalf("unknown item covered: %+v", r)
		}
	}
}

const observerCatalog = `version: 4
rules:
  - id: inventory
    category: PII
    action: enforce
    pattern: 'INV-[0-9]+'
    layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}
  - id: digits
    category: PII
    action: observe
    pattern: '[0-9]{2}'
    layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}
`

func observeBestEffort(t *testing.T) {
	body := chatRequest("INV-1 "+strings.Repeat("12 ", 40), false)
	opts := func(best bool) option {
		return withSpec(func(s *engine.PolicySpec) {
			s.Builtins = mapFS(map[string]string{"local.yaml": observerCatalog})
			s.Budget.Candidates = engine.ScalingLimit{Base: 10, HardCap: 10}
			s.Failure.ObserveStrict = !best
		})
	}
	w := newWorld(t, opts(true))
	r := w.mask(w.begin(engine.OpenAIChat, false), engine.OpenAIChat, body)
	if r.Coverage.ObserveSkipped != 1 || !strings.Contains(r.Coverage.Reason, engine.CodeWorkBudget) || bytes.Contains(r.Body, []byte("INV-1")) {
		t.Fatalf("best effort: %+v %s", r.Coverage, r.Body)
	}
	strict := newWorld(t, opts(false))
	fault(t, strict.begin(engine.OpenAIChat, false).Mask(bg, doc(engine.OpenAIChat, body)).Fault, engine.CodeObserveFailed)
}

func contextDeadline(t *testing.T) {
	w := newWorld(t)
	canceled, cancel := context.WithCancel(bg)
	cancel()
	fault(t, w.eng.Begin(canceled, engine.BeginRequest{Scope: scope, Format: engine.OpenAIChat, Operation: engine.Generate, EndpointID: "x"}).Fault, engine.CodeCanceled)
	x := w.begin(engine.OpenAIChat, false)
	fault(t, x.Mask(canceled, doc(engine.OpenAIChat, chatRequest(email, false))).Fault, engine.CodeCanceled)
	expired, stop := context.WithDeadline(bg, time.Unix(1, 0))
	defer stop()
	y, _ := w.streamedChat(email)
	s := w.stream(y, sseInfo(engine.OpenAIChat))
	r := s.Push(expired, []byte(chatDone))
	fault(t, r.Fault, engine.CodeDeadline)
	if r.Action != engine.Abort || len(r.Output) != 0 {
		t.Fatal("expired push emitted")
	}
	if r := s.Push(bg, []byte(chatDone)); r.Action != engine.Abort {
		t.Fatal("aborted stream continued")
	}
	if c := y.Finish(bg, engine.Delivery{Outcome: engine.DeliveryCanceled}); !c.Done {
		t.Fatalf("cleanup after cancellation: %+v", c)
	}
	slow := newWorld(t, withSpec(func(s *engine.PolicySpec) { s.Budget.MaskTimeout = time.Nanosecond }))
	z := slow.begin(engine.OpenAIChat, false)
	fault(t, z.Mask(bg, doc(engine.OpenAIChat, chatRequest(strings.Repeat(email+" ", 200), false))).Fault, engine.CodeDeadline)
}

func idleDeadline(t *testing.T) {
	w := newWorld(t, withSpec(func(s *engine.PolicySpec) { s.Budget.StreamIdleTimeout = time.Second }))
	x, tok := w.streamedChat(email)
	s := w.stream(x, sseInfo(engine.OpenAIChat))
	for range 3 {
		w.advance(600 * time.Millisecond)
		if r := s.Push(bg, []byte(": keep-alive\n\n")); r.Action == engine.Abort {
			if r.Fault.Code != engine.CodeIdleTimeout {
				t.Fatal(r.Fault)
			}
			goto useful
		}
	}
	t.Fatal("keep-alives extended the idle timeout")
useful:
	y, _ := w.streamedChat(email)
	s = w.stream(y, sseInfo(engine.OpenAIChat))
	for range 3 {
		w.advance(600 * time.Millisecond)
		if r := s.Push(bg, []byte(chatFrame(0, "x"))); r.Action == engine.Abort {
			t.Fatal("useful progress timed out")
		}
	}
	_ = tok
}

func captureBeforeQueue(t *testing.T) {
	w := newWorld(t, withSpec(func(s *engine.PolicySpec) {
		s.Capture = engine.CapturePolicy{Mode: engine.CaptureOriginals, MaxBodyBytes: 20, MaxFindings: 1}
	}))
	x := w.begin(engine.OpenAIChat, false)
	body := chatRequest("##"+email+"## ##"+email2+"##", false)
	r := w.mask(x, engine.OpenAIChat, body)
	tok := tokens(t, r.Body, email, email2)
	x.Restore(bg, jsonInfo(engine.OpenAIChat), []byte(chatResponse(tok[0]+tok[1])))
	x.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded})
	ev := w.sink.last(t, engine.EventFinish)
	c := ev.Capture
	for _, b := range []engine.CapturedBody{c.OriginalRequest, c.ProtectedRequest, c.ReceivedResponse, c.ClientResponse} {
		if !b.Available || !b.Truncated || len(b.Body) > 20 || !b.TotalBytesKnown || b.TotalBytes <= 20 {
			t.Fatalf("body not capped before handoff: %+v", b)
		}
	}
	if c.OriginalRequest.TotalBytes != uint64(len(body)) {
		t.Fatal("total is not the stage size")
	}
	if len(ev.Findings) != 1 || !c.FindingsTruncated || ev.RequestFindings < 2 || ev.Findings[0].Original != "" {
		t.Fatalf("findings not capped or values leaked: %d %+v", len(ev.Findings), ev.Findings)
	}
	meta := newWorld(t, withSpec(func(s *engine.PolicySpec) { s.Capture = engine.CapturePolicy{MaxBodyBytes: 1 << 20, MaxFindings: 10} }))
	y := meta.begin(engine.OpenAIChat, false)
	meta.mask(y, engine.OpenAIChat, body)
	ev = meta.sink.last(t, engine.EventRequest)
	if ev.Capture.OriginalRequest.Available || ev.Capture.OriginalRequest.Body != nil || !ev.Capture.OriginalsOmitted || !ev.Capture.OriginalRequest.TotalBytesKnown {
		t.Fatalf("metadata capture: %+v", ev.Capture)
	}
	for _, f := range ev.Findings {
		if f.Original != "" || f.Replacement != "" {
			t.Fatal("metadata capture leaked values")
		}
	}
	red := newWorld(t, withSpec(func(s *engine.PolicySpec) {
		s.Capture = engine.CapturePolicy{Mode: engine.CaptureRedacted, MaxBodyBytes: 1 << 20, MaxFindings: 10, IncludeFindingValues: true}
	}))
	z := red.begin(engine.OpenAIChat, false)
	red.mask(z, engine.OpenAIChat, body)
	ev = red.sink.last(t, engine.EventRequest)
	if ev.Capture.OriginalRequest.Available || !ev.Capture.ProtectedRequest.Available || ev.Findings[0].Original != "" {
		t.Fatalf("redacted capture: %+v", ev.Capture)
	}
}

func auditRequired(t *testing.T) {
	if _, err := engine.New(compile(t, engine.PolicySpec{Budget: engine.DefaultBudget(), Failure: engine.FailurePolicy{AuditRequired: true}}),
		engine.Options{}, engine.Dependencies{Keys: &keys{}}); err == nil {
		t.Fatal("required audit without a sink")
	}
	w := newWorld(t, withSpec(func(s *engine.PolicySpec) { s.Failure.AuditRequired = true }))
	w.sink.err = errors.New("disk full")
	x := w.begin(engine.OpenAIChat, false)
	r := x.Mask(bg, doc(engine.OpenAIChat, chatRequest(email, false)))
	fault(t, r.Fault, engine.CodeAuditFailed)
	if r.Action != engine.Reject || r.Body != nil || x.Body() != nil {
		t.Fatal("unaudited request forwarded")
	}
	w.sink.err = nil
	y := w.begin(engine.OpenAIChat, false)
	w.mask(y, engine.OpenAIChat, chatRequest(email, false))
	w.sink.err = errors.New("disk full")
	o := y.Restore(bg, jsonInfo(engine.OpenAIChat), []byte(chatResponse("x")))
	if o.Action != engine.Abort || o.Body != nil {
		t.Fatal("unaudited response delivered")
	}
	if c := y.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded}); c.Done || c.Fault == nil {
		t.Fatal("unaudited finish reported success")
	}
	// An optional sink's failure changes nothing.
	opt := newWorld(t)
	opt.sink.err = errors.New("queue full")
	opt.mask(opt.begin(engine.OpenAIChat, false), engine.OpenAIChat, chatRequest(email, false))
}

func evaluate(t *testing.T, w *world, p *engine.Policy, r engine.EvaluationRequest) engine.EvaluationResult {
	t.Helper()
	res := w.eng.Evaluate(bg, p, r)
	if !res.Accepted || res.Fault != nil {
		t.Fatalf("evaluate: %+v", res.Fault)
	}
	return res
}

var originals = engine.CapturePolicy{Mode: engine.CaptureOriginals, IncludeFindingValues: true}

func evaluateReplay(t *testing.T) {
	w := newWorld(t)
	spec := w.spec
	spec.Layers = []engine.Layer{{Name: "local.yaml", YAML: []byte(inventoryRule)}}
	against := compile(t, spec)
	body := chatRequest("ship INV-42 to "+email, false)
	res := evaluate(t, w, nil, engine.EvaluationRequest{Kind: engine.EvaluateReplay, Capture: originals,
		Replay: &engine.ReplayRequest{Against: against, Document: doc(engine.OpenAIChat, body), EndpointID: "openai-chat"}})
	r := res.Replay
	if r.CurrentRevision != w.pol.Revision() || r.AgainstRevision != against.Revision() || len(r.Current) != len(r.Against) {
		t.Fatalf("replay: %+v", r)
	}
	rules := func(fs []engine.FieldEvaluation) string {
		var ids []string
		for _, f := range fs {
			for _, g := range f.Findings {
				ids = append(ids, g.RuleID+"="+g.Original)
			}
		}
		return strings.Join(ids, ",")
	}
	if strings.Contains(rules(r.Current), "inventory") || !strings.Contains(rules(r.Against), "inventory=INV-42") || !strings.Contains(rules(r.Current), "email") {
		t.Fatalf("current %s against %s", rules(r.Current), rules(r.Against))
	}
	if r.Current[0].Field.Path != r.Against[0].Field.Path || r.Current[0].Field.Text == "" {
		t.Fatal("fields differ")
	}
}

func evaluateExamples(t *testing.T) {
	w := newWorld(t)
	res := evaluate(t, w, nil, engine.EvaluationRequest{Kind: engine.EvaluateExamples, Examples: &engine.ExamplesRequest{RuleID: "email", Cases: []engine.ExampleCase{
		{Name: "doc", Document: doc(engine.OpenAIChat, chatRequest("to "+email, false)), EndpointID: "openai-chat", WantMatch: true},
		{Name: "neg", Sample: &engine.FieldSample{Text: "no address here"}, WantMatch: false},
		{Name: "wrong", Sample: &engine.FieldSample{Text: "no address"}, WantMatch: true},
	}}})
	ex := res.Examples
	if len(ex) != 3 || !ex[0].Matched || !ex[0].Passed || ex[1].Matched || !ex[1].Passed || ex[2].Passed {
		t.Fatalf("examples: %+v", ex)
	}
	for _, f := range ex[0].Findings {
		if f.RuleID != "email" || f.Original != "" {
			t.Fatalf("narrowing or capture: %+v", f)
		}
	}
}

func evaluateDraft(t *testing.T) {
	w := newWorld(t)
	alone := compile(t, engine.PolicySpec{Builtins: mapFS(map[string]string{"draft.yaml": inventoryRule}), Budget: engine.DefaultBudget()})
	before := w.eng.Status().Revision
	res := evaluate(t, w, nil, engine.EvaluationRequest{Kind: engine.EvaluateDraft, Draft: &engine.DraftRequest{Draft: alone, Cases: []engine.EvaluationCase{
		{ID: "flow-1", Document: doc(engine.OpenAIChat, chatRequest("INV-7 for "+email, false)), EndpointID: "openai-chat"},
		{ID: "sample", Sample: &engine.FieldSample{Text: "INV-8", Mode: engine.SelectorOnlySample}},
	}}})
	d := res.Draft
	if len(d) != 2 || d[0].ID != "flow-1" {
		t.Fatalf("draft: %+v", d)
	}
	has := func(fs []engine.FieldEvaluation, rule string) bool {
		for _, f := range fs {
			for _, g := range f.Findings {
				if g.RuleID == rule {
					return true
				}
			}
		}
		return false
	}
	if !has(d[0].Draft, "inventory") || has(d[0].Draft, "email") || !has(d[0].Current, "email") || has(d[0].Current, "inventory") || !has(d[1].Draft, "inventory") {
		t.Fatalf("draft comparison wrong: %+v", d)
	}
	if w.eng.Status().Revision != before {
		t.Fatal("evaluation changed the live policy")
	}
}

func evaluatePrivateCopy(t *testing.T) {
	w := newWorld(t)
	pc := func(body string, snap engine.StateSnapshot, only bool) *engine.PrivateCopyResult {
		return evaluate(t, w, nil, engine.EvaluationRequest{Kind: engine.EvaluatePrivateCopy, PrivateCopy: &engine.PrivateCopyRequest{
			Document: doc(engine.OpenAIChat, body), EndpointID: "openai-chat", Snapshot: snap, ContainsOnly: only}}).PrivateCopy
	}
	meta := `{"model":"m","metadata":{"owner":"` + email + `"},"messages":[{"role":"user","content":"hi"}]}`
	if r := pc(meta, engine.StateSnapshot{}, false); !r.Contains || r.Body.Available || r.Body.Body != nil {
		t.Fatalf("metadata value missed: %+v", r)
	}
	clean := chatRequest("hello there", false)
	if r := pc(clean, engine.StateSnapshot{}, false); r.Contains || !r.Body.Available || string(r.Body.Body) != clean {
		t.Fatalf("clean body: %+v", r)
	}
	if r := pc(clean, engine.StateSnapshot{}, true); r.Body.Body != nil {
		t.Fatal("contains-only copied the body")
	}
	alias := engine.StateSnapshot{Pairs: []engine.ReplacementPair{{Marker: "Ivan Petrov", Original: "Real Name", AliasType: "person_name", Group: "Ivan Petrov"}}}
	if r := pc(chatRequest("hello Ivan Petrov", false), alias, true); r.Contains {
		t.Fatal("issued alias counted as sensitive")
	}
	bad := w.eng.Evaluate(bg, nil, engine.EvaluationRequest{Kind: engine.EvaluatePrivateCopy, PrivateCopy: &engine.PrivateCopyRequest{
		Document: doc(engine.OpenAIChat, `{"broken`), EndpointID: "openai-chat"}})
	if bad.Accepted || bad.Fault == nil || bad.PrivateCopy != nil {
		t.Fatal("parse failure reported clean")
	}
}

func evaluateEditor(t *testing.T) {
	w := newWorld(t)
	res := evaluate(t, w, nil, engine.EvaluationRequest{Kind: engine.EvaluateEditor, Editor: &engine.EditorRequest{
		RuleYAML: []byte("id: cell\ncategory: PII\naction: enforce\npattern: '(?P<value>{{geohash}})'\nlayout: {value: value, parts: [{hide: {capture: value, type: coordinates}}]}\n"), IncludeRegistries: true}})
	e := res.Editor
	if !e.Valid || strings.Contains(e.ExpandedPattern, "{{") || len(e.Macros) == 0 || len(e.Templates) == 0 {
		t.Fatalf("editor: valid=%v diag=%+v", e.Valid, e.Diagnostics)
	}
	if !strings.Contains(e.Macros[0].Pattern, "{{") || e.Macros[0].Name == "" {
		t.Fatalf("macro metadata: %+v", e.Macros[0])
	}
	// A lexicon rule reads the datasets of the running catalog.
	town := "id: town\ncategory: PII\naction: enforce\nlexicon: cities\nboundary: identifier\nlayout: {value: $match, parts: [{hide: {capture: $value, type: city}}]}\nmask: {mode: alias, pool: city_aliases}\nexamples: {match: [из Москвы]}\n"
	res = evaluate(t, w, nil, engine.EvaluationRequest{Kind: engine.EvaluateEditor, Editor: &engine.EditorRequest{RuleYAML: []byte(town)}})
	if !res.Editor.Valid || res.Editor.ExpandedPattern != "" {
		t.Fatalf("lexicon editor: %+v", res.Editor)
	}
	res = evaluate(t, w, nil, engine.EvaluationRequest{Kind: engine.EvaluateEditor, Editor: &engine.EditorRequest{RuleYAML: []byte(strings.Replace(town, "lexicon: cities", "lexicon: nowhere", 1))}})
	if res.Editor.Valid || res.Editor.Diagnostics[0].Code != "unknown_dataset" {
		t.Fatalf("unknown dataset: %+v", res.Editor)
	}
}

func evaluateNoSideEffects(t *testing.T) {
	w := newWorld(t)
	publishResponses(t, w, scope, "resp_1", email)
	events := len(w.sink.all())
	loads, publish, renews := w.store.counts()
	body := responsesRequest("again "+email, "resp_1")
	for _, r := range []engine.EvaluationRequest{
		{Kind: engine.EvaluateReplay, Replay: &engine.ReplayRequest{Against: w.pol, Document: doc(engine.OpenAIResponses, body), EndpointID: "x", IncludeObserve: true}},
		{Kind: engine.EvaluateExamples, Examples: &engine.ExamplesRequest{Cases: []engine.ExampleCase{{Document: doc(engine.OpenAIResponses, body), EndpointID: "x"}}}},
		{Kind: engine.EvaluateDraft, Draft: &engine.DraftRequest{Draft: w.pol, Cases: []engine.EvaluationCase{{Document: doc(engine.OpenAIResponses, body), EndpointID: "x"}}}},
		{Kind: engine.EvaluatePrivateCopy, PrivateCopy: &engine.PrivateCopyRequest{Document: doc(engine.OpenAIResponses, body), EndpointID: "x"}},
		{Kind: engine.EvaluateEditor, Editor: &engine.EditorRequest{IncludeRegistries: true}},
	} {
		res := evaluate(t, w, nil, r)
		for _, f := range res.Draft {
			for _, fe := range f.Current {
				if fe.Field.Text != "" {
					t.Fatal("uncaptured text returned")
				}
				for _, g := range fe.Findings {
					if g.Original != "" {
						t.Fatal("uncaptured value returned")
					}
				}
			}
		}
	}
	if l, p, n := w.store.counts(); l != loads || p != publish || n != renews || len(w.sink.all()) != events {
		t.Fatal("evaluation touched history or events")
	}
}

func zeroAndUnknownActions(t *testing.T) {
	if engine.Reject != 0 || engine.Abort != 0 || engine.FramingInvalid != 0 || engine.EvaluationInvalid != 0 {
		t.Fatal("zero values must refuse")
	}
	var nilX *engine.Exchange
	for _, x := range []*engine.Exchange{nilX, {}} {
		if r := x.Mask(bg, doc(engine.OpenAIChat, "{}")); r.Action != engine.Reject || r.Fault == nil || r.Body != nil {
			t.Fatal("zero exchange masked")
		}
		if r := x.Restore(bg, jsonInfo(engine.OpenAIChat), []byte("{}")); r.Action != engine.Abort || r.Body != nil {
			t.Fatal("zero exchange restored")
		}
		if x.BindBackend(bg, "b").Bound || x.Verify(bg, engine.Document{}).Verified || x.StartStream(bg, sseInfo(engine.OpenAIChat)).Stream != nil {
			t.Fatal("zero exchange accepted an operation")
		}
		if c := x.Finish(bg, engine.Delivery{}); c.Done {
			t.Fatal("zero exchange finished")
		}
	}
	var nilS *engine.Stream
	for _, s := range []*engine.Stream{nilS, {}} {
		if r := s.Push(bg, []byte("x")); r.Action != engine.Abort || len(r.Output) != 0 || r.Fault == nil {
			t.Fatal("zero stream emitted")
		}
	}
	var nilE *engine.Engine
	for _, e := range []*engine.Engine{nilE, {}} {
		if e.Begin(bg, engine.BeginRequest{}).Exchange != nil || e.Evaluate(bg, nil, engine.EvaluationRequest{}).Accepted || e.Status().Ready {
			t.Fatal("zero engine admitted")
		}
	}
	if p, err := engine.Compile(bg, engine.PolicySpec{}); p != nil || err == nil {
		t.Fatal("zero budget compiled")
	}
	if e, err := engine.New(nil, engine.Options{}, engine.Dependencies{}); e != nil || err == nil {
		t.Fatal("engine without policy")
	}
	w := newWorld(t)
	if res := w.eng.Evaluate(bg, nil, engine.EvaluationRequest{Kind: 99, Editor: &engine.EditorRequest{}}); res.Accepted {
		t.Fatal("unknown evaluation kind accepted")
	}
	if res := w.eng.Evaluate(bg, nil, engine.EvaluationRequest{Kind: engine.EvaluateEditor, Editor: &engine.EditorRequest{}, Replay: &engine.ReplayRequest{}}); res.Accepted {
		t.Fatal("ambiguous union accepted")
	}
	x := w.begin(engine.OpenAIChat, false)
	w.mask(x, engine.OpenAIChat, chatRequest(email, false))
	if r := x.Finish(bg, engine.Delivery{Outcome: 9}); r.Done || r.Fault == nil {
		t.Fatal("unknown outcome accepted")
	}
}

func concurrentEngine(t *testing.T) {
	w := newWorld(t)
	other := compile(t, engine.PolicySpec{Budget: engine.DefaultBudget(), Mode: engine.RedactMode})
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for range 20 {
				switch i % 4 {
				case 0:
					if b := w.eng.Begin(bg, engine.BeginRequest{Scope: scope, Format: engine.OpenAIChat, Operation: engine.Generate, EndpointID: "x"}); b.Exchange != nil {
						b.Exchange.Mask(bg, doc(engine.OpenAIChat, chatRequest(email, false)))
						b.Exchange.Finish(bg, engine.Delivery{})
					}
				case 1:
					w.eng.Reload(bg, other)
					w.eng.Reload(bg, w.pol)
				case 2:
					w.eng.Status()
				case 3:
					w.eng.Evaluate(bg, nil, engine.EvaluationRequest{Kind: engine.EvaluateEditor, Editor: &engine.EditorRequest{}})
				}
			}
		})
	}
	wg.Wait()
	x := w.begin(engine.OpenAIChat, false)
	var masked, restored sync.Map
	for i := range 6 {
		wg.Go(func() {
			r := x.Mask(bg, doc(engine.OpenAIChat, chatRequest(email, false)))
			masked.Store(i, r.Fault == nil)
			o := x.Restore(bg, jsonInfo(engine.OpenAIChat), []byte(chatResponse("x")))
			restored.Store(i, o.Action == engine.Deliver)
			x.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded})
			x.Body()
			x.Digest()
		})
	}
	wg.Wait()
	count := func(m *sync.Map) (n int) {
		m.Range(func(_, v any) bool {
			if v.(bool) {
				n++
			}
			return true
		})
		return
	}
	if count(&masked) != 1 || count(&restored) > 1 {
		t.Fatalf("lifecycle not serialized: masks %d restores %d", count(&masked), count(&restored))
	}
	if err := w.eng.Close(bg); err != nil {
		t.Fatal(err)
	}
	if w.eng.Begin(bg, engine.BeginRequest{Scope: scope, Format: engine.OpenAIChat, Operation: engine.Generate, EndpointID: "x"}).Exchange != nil {
		t.Fatal("closed engine admitted")
	}
	if w.eng.Status().Ready || w.eng.Close(bg) != nil {
		t.Fatal("close is not idempotent")
	}
}

func responsePassthroughExact(t *testing.T) {
	w := newWorld(t)
	for _, info := range []engine.ResponseInfo{
		{Format: engine.OpenAIChat, StatusCode: 500, Framing: engine.JSONDocument, MediaType: "application/json"},
		{Format: engine.OpenAIChat, StatusCode: 200, Framing: engine.JSONDocument, MediaType: "text/html"},
		{Format: engine.OpenAIChat, StatusCode: 200, Framing: engine.JSONDocument},
	} {
		x := w.begin(engine.OpenAIChat, false)
		r := w.mask(x, engine.OpenAIChat, chatRequest("##"+email+"##", false))
		body := []byte(chatResponse(tokens(t, r.Body, email)[0]))
		o := x.Restore(bg, info, body)
		if o.Action != engine.PassUpstream || !o.Partial || !bytes.Equal(o.Body, body) || o.Changed {
			t.Fatalf("%+v: %+v", info, o)
		}
	}
	// A provider error event after a delivered prefix passes the rest as is.
	x := w.begin(engine.Claude, true)
	r := w.mask(x, engine.Claude, claudeRequest("##"+email+"##", ""))
	tok := tokens(t, r.Body, email)
	full := claudeStream("msg_e", "hi "+tok[0])
	cut := strings.Index(full, "event: content_block_stop")
	errFrame := "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded\"}}\n\n"
	s := w.stream(x, sseInfo(engine.Claude))
	first := s.Push(bg, []byte(full[:cut]))
	second := s.Push(bg, []byte(errFrame))
	end := s.Finish(bg, engine.StreamEnd{Kind: engine.CleanEOF})
	got := string(bytes.Join(append(append(first.Output, second.Output...), end.Output...), nil))
	if want := strings.ReplaceAll(full[:cut], tok[0], email) + errFrame; got != want || second.Action != engine.PassUpstream {
		t.Fatalf("error event: %v\n%q\n%q", second.Action, got, want)
	}
	// Refusal: held content leaves as upstream bytes, never restored text.
	y := w.begin(engine.Claude, true)
	r = w.mask(y, engine.Claude, claudeRequest("##"+email+"##", ""))
	tok = tokens(t, r.Body, email)
	held := strings.Replace(claudeStream("msg_r", tok[0][:6]), `"stop_reason":"end_turn"`, `"stop_reason":"refusal"`, 1)
	out, last := run(t, w.stream(y, sseInfo(engine.Claude)), held)
	if out != held || last.Action != engine.PassUpstream {
		t.Fatalf("refusal: %q", out)
	}
}

func responsePassthroughFault(t *testing.T) {
	w := newWorld(t)
	x := w.begin(engine.OpenAIChat, false)
	w.mask(x, engine.OpenAIChat, chatRequest(email, false))
	o := x.Restore(bg, jsonInfo(engine.OpenAIChat), []byte(`not json`))
	if o.Action != engine.PassUpstream || o.Fault == nil || string(o.Body) != "not json" {
		t.Fatalf("diagnostic pass-through: %+v", o)
	}
	y := w.begin(engine.OpenAIChat, false)
	w.mask(y, engine.OpenAIChat, chatRequest(email, false))
	canceled, cancel := context.WithCancel(bg)
	cancel()
	o = y.Restore(canceled, jsonInfo(engine.OpenAIChat), []byte(chatResponse("x")))
	if o.Action != engine.Abort || o.Body != nil || o.Fault == nil {
		t.Fatalf("canceled restore: %+v", o)
	}
	for _, r := range []engine.ResponseResult{o} {
		if r.Action != engine.PassUpstream && r.Fault != nil && len(r.Body) != 0 {
			t.Fatal("a fault carried output outside PassUpstream")
		}
	}
}

func deferredBackend(t *testing.T) {
	w := newWorld(t)
	unbound := engine.Scope{Tenant: "t", Client: "c"}
	x := w.beginWith(engine.BeginRequest{Scope: unbound, Format: engine.OpenAIResponses})
	r := w.mask(x, engine.OpenAIResponses, responsesRequest("##"+email+"##", ""))
	if b := x.BindBackend(bg, "b"); !b.Bound || b.Fault != nil {
		t.Fatalf("bind after parentless mask: %+v", b)
	}
	if b := x.BindBackend(bg, "b"); !b.Bound {
		t.Fatal("rebinding the same backend must be a no-op")
	}
	tok := tokens(t, r.Body, email)
	x.Restore(bg, jsonInfo(engine.OpenAIResponses), []byte(responsesResponse("resp_d", tok[0])))
	x.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded})
	if _, ok, _ := w.store.Load(bg, scope, "resp_d"); !ok {
		t.Fatal("bound exchange did not publish")
	}
	y := w.beginWith(engine.BeginRequest{Scope: unbound, Format: engine.OpenAIResponses})
	fault(t, y.Mask(bg, doc(engine.OpenAIResponses, responsesRequest("x", "resp_d"))).Fault, engine.CodeBackendRequired)
	z := w.beginWith(engine.BeginRequest{Scope: unbound, Format: engine.OpenAIResponses})
	z.BindBackend(bg, "b")
	w.mask(z, engine.OpenAIResponses, responsesRequest("x", "resp_d"))
	fault(t, z.BindBackend(bg, "b2").Fault, engine.CodeBackendMismatch)
	if o := z.Restore(bg, jsonInfo(engine.OpenAIResponses), []byte(responsesResponse("resp_e", "x"))); o.Action != engine.Abort {
		t.Fatal("backend mismatch is not terminal")
	}
}

func observeAction(t *testing.T) {
	w := newWorld(t, withSpec(func(s *engine.PolicySpec) { s.Mode = engine.ObserveMode }), withDeps(func(d *engine.Dependencies) { d.Keys = nil }))
	x := w.begin(engine.OpenAIChat, false)
	body := chatRequest(email, false)
	r := x.Mask(bg, doc(engine.OpenAIChat, body))
	if r.Action != engine.ForwardObserved || r.Fault != nil || r.Coverage.FieldsProtected != 0 || !r.Coverage.Complete || string(r.Body) != body || r.Changed {
		t.Fatalf("observe: %+v", r)
	}
	ev := w.sink.last(t, engine.EventRequest)
	if ev.Mode != engine.ObserveMode || ev.RequestAction != engine.ForwardObserved || ev.RequestFindings == 0 {
		t.Fatalf("observe event: %+v", ev)
	}
	y := w.begin(engine.OpenAIChat, false)
	if r := y.Mask(bg, doc(engine.OpenAIChat, `{"messages":[{"role":"user","content":[{"type":"mystery"}]}]}`)); r.Action != engine.Reject {
		t.Fatal("observe failure forwarded")
	}
}

func coverageConfiguration(t *testing.T) {
	w := newWorld(t)
	for format, body := range map[engine.Format]string{
		engine.OpenAIChat:      `{"model":"m","temperature":0.2,"metadata":{"k":"v"},"prompt_cache_key":"abc","messages":[{"role":"user","content":"##` + email + `##"}]}`,
		engine.Claude:          `{"model":"m","max_tokens":5,"metadata":{"user_id":"u"},"messages":[{"role":"user","content":[{"type":"text","text":"##` + email + `##","cache_control":{"type":"ephemeral"}}]}]}`,
		engine.OpenAIResponses: `{"model":"m","prompt_cache_key":"p","reasoning":{"effort":"low"},"input":[{"role":"user","content":[{"type":"input_text","text":"##` + email + `##"}]}]}`,
		engine.Gemini:          `{"generationConfig":{"temperature":1},"contents":[{"role":"user","parts":[{"text":"##` + email + `##"}]}]}`,
	} {
		x := w.begin(format, false)
		r := w.mask(x, format, body)
		tokens(t, r.Body, email)
		if r.Coverage.FieldsVisited == 0 || r.Coverage.FieldsProtected == 0 {
			t.Fatalf("%s coverage: %+v", format, r.Coverage)
		}
	}
}

func evaluateDocumentWalker(t *testing.T) {
	w := newWorld(t)
	spec := w.spec
	spec.Layers = []engine.Layer{{Name: "local.yaml", YAML: []byte(strings.Replace(inventoryRule, "enforce", "observe", 1))}}
	p := compile(t, spec)
	body := `{"model":"m","max_tokens":9,"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"1","name":"map","input":{"lat":55.75,"lon":37.6,"note":"INV-3 ` + email + `"}}]}]}`
	res := evaluate(t, w, p, engine.EvaluationRequest{Kind: engine.EvaluateReplay, Capture: originals,
		Replay: &engine.ReplayRequest{Against: p, Document: doc(engine.Claude, body), EndpointID: "anthropic-messages", IncludeObserve: true}})
	var structure, keyed, observed bool
	for _, f := range res.Replay.Current {
		if f.Field.Structure != "" && len(f.Field.SourceParts) == 2 && len(f.Findings) > 0 {
			structure = true
		}
		if f.Field.Key == "note" && f.Field.EndpointID == "anthropic-messages" && f.Field.Format == engine.Claude {
			keyed = true
			for _, g := range f.Findings {
				if g.RuleID == "inventory" && g.Observed {
					observed = true
				}
			}
		}
	}
	if !structure || !keyed || !observed {
		t.Fatalf("walker fields: structure=%v keyed=%v observed=%v %+v", structure, keyed, observed, res.Replay.Current)
	}
}

func evaluateHitSnippet(t *testing.T) {
	w := newWorld(t)
	text := "contact " + email + " or INV-5 today"
	body := chatRequest(text, false)
	local := "canary.person"
	start := strings.Index(text, local)
	hit := engine.HitExampleRequest{Document: doc(engine.OpenAIChat, body), EndpointID: "openai-chat", Path: "/messages/0/content",
		RuleID: "email", Hit: engine.Span{Start: start, End: start + len(local)}, ContextBytes: 4096}
	res := evaluate(t, w, nil, engine.EvaluationRequest{Kind: engine.EvaluateExamples, Capture: originals, Examples: &engine.ExamplesRequest{Hit: &hit}})
	h := res.HitExample
	if !h.Available || h.Text[h.Hit.Start:h.Hit.End] != local || !strings.Contains(h.Text, email) {
		t.Fatalf("snippet: %+v", h)
	}
	withRule := hit
	withRule.RuleYAML = []byte(inventoryRule[strings.Index(inventoryRule, "  - id:")+4:])
	withRule.RuleYAML = []byte(strings.ReplaceAll(string(withRule.RuleYAML), "\n    ", "\n"))
	withRule.RuleID = "inventory"
	i := strings.Index(text, "INV-5")
	withRule.Hit = engine.Span{Start: i, End: i + 5}
	res = evaluate(t, w, nil, engine.EvaluationRequest{Kind: engine.EvaluateExamples, Capture: originals, Examples: &engine.ExamplesRequest{Hit: &withRule}})
	if h := res.HitExample; !h.Available || strings.Contains(h.Text, email) || h.Text[h.Hit.Start:h.Hit.End] != "INV-5" {
		t.Fatalf("foreign finding included: %+v", h)
	}
	res = evaluate(t, w, nil, engine.EvaluationRequest{Kind: engine.EvaluateExamples, Examples: &engine.ExamplesRequest{Hit: &hit}})
	if res.HitExample.Available || res.HitExample.Text != "" {
		t.Fatal("snippet without capture authorization")
	}
	bad := hit
	bad.Hit = engine.Span{Start: start + 1, End: start + len(local) + 400}
	if r := w.eng.Evaluate(bg, nil, engine.EvaluationRequest{Kind: engine.EvaluateExamples, Examples: &engine.ExamplesRequest{Hit: &bad}}); r.Accepted {
		t.Fatal("invalid coordinates accepted")
	}
}

func evaluateFullEditor(t *testing.T) {
	w := newWorld(t)
	src := "id: ticket\ncategory: SECRETS\naction: observe\nflags: [IGNORECASE]\npattern: '(?P<value>tk-(?P<body>[a-z0-9]{8}))'\nlayout: {value: value, parts: [{hide: {capture: value, type: secret}}]}\nexamples: {match: ['tk-abcd1234'], skip: ['tk-short']}\n"
	e := evaluate(t, w, nil, engine.EvaluationRequest{Kind: engine.EvaluateEditor, Editor: &engine.EditorRequest{RuleYAML: []byte(src), IncludeRegistries: true}}).Editor
	if !e.Valid || len(e.Diagnostics) != 0 || strings.Join(e.CaptureNames, ",") != "value,body" {
		t.Fatalf("editor: %+v", e)
	}
	for name, reg := range map[string][]engine.RegistryEntry{"templates": e.Templates, "macros": e.Macros, "checks": e.Checks, "boundaries": e.Boundaries,
		"layouts": e.Layouts, "structures": e.Structures, "categories": e.Categories, "actions": e.Actions, "specificities": e.Specificities,
		"flags": e.Flags, "keywords": e.Keywords, "entity types": e.EntityTypes} {
		if len(reg) == 0 {
			t.Fatalf("registry %s is empty", name)
		}
	}
	bad := evaluate(t, w, nil, engine.EvaluationRequest{Kind: engine.EvaluateEditor, Editor: &engine.EditorRequest{RuleYAML: []byte(strings.Replace(src, "tk-short", "tk-abcd9999", 1))}}).Editor
	if bad.Valid || len(bad.Diagnostics) != 1 || bad.Diagnostics[0].Field != "examples.skip[0]" || bad.Diagnostics[0].Rule != "ticket" {
		t.Fatalf("failing example: %+v", bad.Diagnostics)
	}
}

func writtenFindings(t *testing.T) {
	w := newWorld(t)
	x, tok := w.streamedChat(email, email2)
	s := w.stream(x, sseInfo(engine.OpenAIChat))
	first := s.Push(bg, []byte(chatFrame(0, tok[0])))
	firstLen := len(bytes.Join(first.Output, nil))
	run(t, s, chatFrame(0, " "+tok[1])+chatEnd(0)+chatDone)
	x.Finish(bg, engine.Delivery{Outcome: engine.DeliveryCanceled, WrittenBytes: uint64(firstLen), WrittenBytesKnown: true})
	ev := w.sink.last(t, engine.EventFinish)
	var response []engine.Finding
	for _, f := range ev.Findings {
		if f.Direction == "response" {
			response = append(response, f)
		}
	}
	if !ev.ConfirmationKnown || ev.ConfirmedThrough != uint64(firstLen) || len(response) != 2 || ev.ResponseFindings != 4 {
		t.Fatalf("confirmed: known=%v through=%d findings=%d total=%d", ev.ConfirmationKnown, ev.ConfirmedThrough, len(response), ev.ResponseFindings)
	}
	y, tok := w.streamedChat(email)
	run(t, w.stream(y, sseInfo(engine.OpenAIChat)), chatFrame(0, tok[0])+chatEnd(0)+chatDone)
	y.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded})
	if ev := w.sink.last(t, engine.EventFinish); ev.ConfirmationKnown || ev.ConfirmedThrough != 0 {
		t.Fatal("unknown delivery reported as known")
	}
}

func shadowedTotals(t *testing.T) {
	dup := inventoryRule + strings.Replace(inventoryRule[strings.Index(inventoryRule, "  - id:"):], "inventory", "other1", 1) +
		strings.Replace(inventoryRule[strings.Index(inventoryRule, "  - id:"):], "inventory", "other2", 1)
	w := newWorld(t, withSpec(func(s *engine.PolicySpec) {
		s.Builtins = mapFS(map[string]string{"d.yaml": dup})
		s.Capture.MaxFindings = 1
	}))
	x := w.begin(engine.OpenAIChat, false)
	w.mask(x, engine.OpenAIChat, chatRequest("INV-1 INV-2 INV-3", false))
	ev := w.sink.last(t, engine.EventRequest)
	if len(ev.Shadowed) != 1 || ev.Shadowed[0].Count != 3 || !ev.ShadowedTruncated || ev.RequestFindings != 3 || len(ev.Findings) != 1 || !ev.Capture.FindingsTruncated {
		t.Fatalf("shadowed %+v truncated=%v findings %d/%d", ev.Shadowed, ev.ShadowedTruncated, len(ev.Findings), ev.RequestFindings)
	}
}

func verifyHandoff(t *testing.T) {
	w := newWorld(t)
	x := w.begin(engine.OpenAIChat, false)
	fault(t, x.Verify(bg, doc(engine.OpenAIChat, "{}")).Fault, engine.CodeInvalidState)
	r := w.mask(x, engine.OpenAIChat, chatRequest(email, false))
	mutated := append(bytes.Clone(r.Body[:len(r.Body)-1]), ' ', '}')
	fault(t, x.Verify(bg, doc(engine.OpenAIChat, string(mutated))).Fault, engine.CodeDigestMismatch)
	fault(t, x.Verify(bg, doc(engine.Claude, string(r.Body))).Fault, engine.CodeFormatMismatch)
	fault(t, x.Verify(bg, engine.Document{Format: engine.OpenAIChat, Operation: engine.CountTokens, Body: r.Body}).Fault, engine.CodeOperationMismatch)
	if v := x.Verify(bg, doc(engine.OpenAIChat, string(r.Body))); !v.Verified {
		t.Fatal(v.Fault)
	}
	if !bytes.Equal(x.Body(), r.Body) {
		t.Fatal("verify remasked")
	}
}

func invalidFraming(t *testing.T) {
	w := newWorld(t)
	x := w.begin(engine.OpenAIChat, false)
	w.mask(x, engine.OpenAIChat, chatRequest(email, false))
	o := x.Restore(bg, engine.ResponseInfo{Format: engine.OpenAIChat, StatusCode: 200, MediaType: "application/json"}, []byte(chatResponse("x")))
	fault(t, o.Fault, engine.CodeInvalidFraming)
	if o.Action != engine.Abort {
		t.Fatal("missing framing delivered")
	}
	y, _ := w.streamedChat(email)
	fault(t, y.StartStream(bg, engine.ResponseInfo{Format: engine.OpenAIChat, StatusCode: 200, Framing: 9, MediaType: "text/event-stream"}).Fault, engine.CodeInvalidFraming)
	z := w.begin(engine.OpenAIChat, false)
	w.mask(z, engine.OpenAIChat, chatRequest(email, false))
	fault(t, z.Restore(bg, engine.ResponseInfo{Format: engine.OpenAIChat, Framing: engine.JSONDocument, MediaType: "application/json"}, nil).Fault, engine.CodeInvalidInput)
}

func keyLength(t *testing.T) {
	for _, size := range []int{16, 31, 33, 64} {
		w := newWorld(t)
		w.keys.size = size
		fault(t, w.eng.Begin(bg, engine.BeginRequest{Scope: scope, Format: engine.OpenAIChat, Operation: engine.Generate, EndpointID: "x"}).Fault, engine.CodeKeyUnavailable)
	}
	w := newWorld(t)
	w.keys.err = errors.New("vault sealed")
	f := w.eng.Begin(bg, engine.BeginRequest{Scope: scope, Format: engine.OpenAIChat, Operation: engine.Generate, EndpointID: "x"}).Fault
	fault(t, f, engine.CodeKeyUnavailable)
	if strings.Contains(f.Reason, "vault") {
		t.Fatal("key provider error leaked")
	}
}

const scopedRule = `version: 4
rules:
  - id: inventory
    category: PII
    action: enforce
    pattern: 'INV-[0-9]+'
    scope: {endpoints: [warehouse]}
    layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}
`

func sampleMatches(t *testing.T, w *world, p *engine.Policy, s engine.FieldSample) bool {
	t.Helper()
	res := evaluate(t, w, p, engine.EvaluationRequest{Kind: engine.EvaluateExamples, Examples: &engine.ExamplesRequest{RuleID: "inventory",
		Cases: []engine.ExampleCase{{Sample: &s, WantMatch: true}}}})
	return res.Examples[0].Matched
}

func fieldSampleContext(t *testing.T) {
	w := newWorld(t)
	p := compile(t, engine.PolicySpec{Builtins: mapFS(map[string]string{"s.yaml": scopedRule}), Budget: engine.DefaultBudget()})
	if !sampleMatches(t, w, p, engine.FieldSample{Text: "INV-1", EndpointID: "warehouse"}) {
		t.Fatal("literal endpoint did not select the scoped rule")
	}
	if sampleMatches(t, w, p, engine.FieldSample{Text: "INV-1", EndpointID: "openai-chat"}) || sampleMatches(t, w, p, engine.FieldSample{Text: "INV-1"}) {
		t.Fatal("scope ignored for a contextual sample")
	}
}

func fieldSampleSelectorOnly(t *testing.T) {
	w := newWorld(t)
	p := compile(t, engine.PolicySpec{Builtins: mapFS(map[string]string{"s.yaml": scopedRule}), Budget: engine.DefaultBudget()})
	if !sampleMatches(t, w, p, engine.FieldSample{Text: "INV-1", Mode: engine.SelectorOnlySample}) {
		t.Fatal("selector-only sample applied the endpoint scope")
	}
	if sampleMatches(t, w, p, engine.FieldSample{Text: "nothing", Mode: engine.SelectorOnlySample}) {
		t.Fatal("selector-only bypassed the pattern")
	}
	for _, s := range []engine.FieldSample{
		{Text: "INV-1", Mode: engine.SelectorOnlySample, EndpointID: "warehouse"},
		{Text: "INV-1", Selector: &engine.SampleSelector{Keys: []string{"k"}}},
		{Text: "INV-1", Mode: 7},
	} {
		r := w.eng.Evaluate(bg, p, engine.EvaluationRequest{Kind: engine.EvaluateExamples, Examples: &engine.ExamplesRequest{Cases: []engine.ExampleCase{{Sample: &s}}}})
		if r.Accepted {
			t.Fatalf("sample %+v accepted", s)
		}
	}
}

func fieldSampleUnion(t *testing.T) {
	w := newWorld(t)
	sample := &engine.FieldSample{}
	for _, c := range []engine.ExampleCase{
		{Document: doc(engine.OpenAIChat, chatRequest("x", false)), EndpointID: "openai-chat", Sample: sample},
		{EndpointID: "openai-chat", Sample: sample},
		{Document: doc(engine.OpenAIChat, chatRequest("x", false))},
	} {
		if r := w.eng.Evaluate(bg, nil, engine.EvaluationRequest{Kind: engine.EvaluateExamples, Examples: &engine.ExamplesRequest{Cases: []engine.ExampleCase{c}}}); r.Accepted {
			t.Fatalf("invalid union accepted: %+v", c)
		}
	}
	res := evaluate(t, w, nil, engine.EvaluationRequest{Kind: engine.EvaluateExamples, Examples: &engine.ExamplesRequest{Cases: []engine.ExampleCase{{Sample: sample}}}})
	if res.Examples[0].Matched || !res.Examples[0].Passed {
		t.Fatal("empty sample")
	}
}

type fingerprinter struct {
	mu   sync.Mutex
	seen []string
	err  error
}

func (f *fingerprinter) Fingerprint(_ context.Context, r engine.FingerprintRequest) (engine.ValueFingerprint, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seen = append(f.seen, r.Original)
	if f.err != nil {
		return engine.ValueFingerprint{}, f.err
	}
	sum := sha256.Sum256([]byte("host-key|" + r.Scope.Tenant + "|" + r.Original))
	return engine.ValueFingerprint{Value: string(sum[:8]), KeyID: "journal-1"}, nil
}

func fingerprintBeforeRedaction(t *testing.T) {
	fp := &fingerprinter{}
	w := newWorld(t, withSpec(func(s *engine.PolicySpec) { s.Capture = engine.CapturePolicy{MaxFindings: 100} }), withDeps(func(d *engine.Dependencies) { d.Fingerprinter = fp }))
	x := w.begin(engine.OpenAIChat, false)
	w.mask(x, engine.OpenAIChat, chatRequest(email+" and "+email, false))
	ev := w.sink.last(t, engine.EventRequest)
	if len(fp.seen) == 0 || !strings.Contains(strings.Join(fp.seen, " "), "canary.person") {
		t.Fatalf("callback did not see originals: %q", fp.seen)
	}
	fingerprints := map[string]bool{}
	for _, f := range ev.Findings {
		if !f.FingerprintKnown || f.FingerprintKeyID != "journal-1" || f.Original != "" || f.Replacement != "" {
			t.Fatalf("finding: %+v", f)
		}
		fingerprints[f.Fingerprint] = true
	}
	if len(fingerprints) >= len(ev.Findings) {
		t.Fatal("equal values did not share a fingerprint")
	}
	calls := len(fp.seen)
	x.Restore(bg, jsonInfo(engine.OpenAIChat), []byte(chatResponse("x")))
	x.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded})
	if len(fp.seen) != calls {
		t.Fatal("later events fingerprinted the same findings again")
	}
}

func fingerprintUnavailable(t *testing.T) {
	for _, fp := range []engine.Fingerprinter{nil, &fingerprinter{err: errors.New("hsm offline: secret=xyz")}} {
		w := newWorld(t, withDeps(func(d *engine.Dependencies) { d.Fingerprinter = fp }))
		r := w.mask(w.begin(engine.OpenAIChat, false), engine.OpenAIChat, chatRequest("##"+email+"##", false))
		tokens(t, r.Body, email)
		ev := w.sink.last(t, engine.EventRequest)
		for _, f := range ev.Findings {
			if f.FingerprintKnown || f.Fingerprint != "" {
				t.Fatal("unavailable fingerprint reported as known")
			}
		}
		if strings.Contains(ev.Reason, "hsm") {
			t.Fatal("callback error leaked")
		}
	}
}

func requestTimings(t *testing.T) {
	w := newWorld(t)
	x := w.begin(engine.OpenAIChat, false)
	w.mask(x, engine.OpenAIChat, chatRequest(email, false))
	tm := w.sink.last(t, engine.EventRequest).Timing
	if tm.Processing == nil || tm.Mask == nil || *tm.Processing < *tm.Mask || tm.Cache != nil || tm.CacheHit != nil {
		t.Fatalf("timing: %+v", tm)
	}
	x.Restore(bg, jsonInfo(engine.OpenAIChat), []byte(chatResponse("x")))
	x.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded})
	if fin := w.sink.last(t, engine.EventFinish).Timing; fin.Processing == nil || *fin.Processing != *tm.Processing {
		t.Fatal("finish event timing is not the cumulative request measurement")
	}
	obs := newWorld(t, withSpec(func(s *engine.PolicySpec) { s.Builtins = mapFS(map[string]string{"o.yaml": observerCatalog}) }), withCache())
	body := `{"model":"m","max_tokens":5,"messages":[{"role":"user","content":"INV-1 12"}]}`
	obs.mask(obs.begin(engine.Claude, false), engine.Claude, body)
	first := obs.sink.last(t, engine.EventRequest).Timing
	obs.mask(obs.begin(engine.Claude, false), engine.Claude, body)
	second := obs.sink.last(t, engine.EventRequest).Timing
	if first.Observe == nil || first.CacheHit == nil || *first.CacheHit || second.CacheHit == nil || !*second.CacheHit || second.Cache == nil {
		t.Fatalf("observe/cache timing: %+v %+v", first, second)
	}
}

func captureStageTotals(t *testing.T) {
	w := newWorld(t, withSpec(func(s *engine.PolicySpec) { s.Capture = engine.CapturePolicy{MaxFindings: 10} }))
	x := w.begin(engine.OpenAIChat, false)
	body := chatRequest(email, false)
	r := w.mask(x, engine.OpenAIChat, body)
	c := w.sink.last(t, engine.EventRequest).Capture
	if c == nil || c.OriginalRequest.TotalBytes != uint64(len(body)) || c.ProtectedRequest.TotalBytes != uint64(len(r.Body)) || !c.ProtectedRequest.TotalBytesKnown {
		t.Fatalf("request totals: %+v", c)
	}
	if c.ReceivedResponse.TotalBytesKnown || c.ClientResponse.TotalBytesKnown {
		t.Fatal("unvisited stage reported as known")
	}
	x.Restore(bg, engine.ResponseInfo{Format: engine.OpenAIChat, StatusCode: 204, Framing: engine.JSONDocument, MediaType: "application/json"}, nil)
	x.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded})
	c = w.sink.last(t, engine.EventFinish).Capture
	if !c.ReceivedResponse.TotalBytesKnown || c.ReceivedResponse.TotalBytes != 0 || c.ReceivedResponse.Available {
		t.Fatalf("empty response is a known zero: %+v", c.ReceivedResponse)
	}
	// A broken stream reports only what was actually consumed.
	y, tok := w.streamedChat(email)
	s := w.stream(y, sseInfo(engine.OpenAIChat))
	part := chatFrame(0, tok[0])[:20]
	s.Push(bg, []byte(part))
	s.Finish(bg, engine.StreamEnd{Kind: engine.UpstreamFailure})
	y.Finish(bg, engine.Delivery{Outcome: engine.DeliveryFailed})
	ev := w.sink.last(t, engine.EventFinish)
	if !ev.Partial || ev.Capture.ReceivedResponse.TotalBytes != uint64(len(part)) {
		t.Fatalf("broken stream totals: %+v", ev.Capture.ReceivedResponse)
	}
}

func attemptIdentity(t *testing.T) {
	w := newWorld(t)
	x := w.beginWith(engine.BeginRequest{Format: engine.OpenAIChat, Correlation: engine.Correlation{ExchangeID: "ex-1", TraceID: "trace", AttemptID: "a1"}})
	w.mask(x, engine.OpenAIChat, chatRequest(email, false))
	fault(t, x.BindAttempt(bg, "a2").Fault, engine.CodeAttemptMismatch)
	x.Restore(bg, jsonInfo(engine.OpenAIChat), []byte(chatResponse("x")))
	x.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded})
	for _, e := range w.sink.all() {
		if e.Correlation.AttemptID != "a1" || e.Correlation.ExchangeID != "ex-1" || e.Correlation.TraceID != "trace" {
			t.Fatalf("correlation: %+v", e.Correlation)
		}
	}
	late := newWorld(t)
	y := late.beginWith(engine.BeginRequest{Format: engine.OpenAIChat, Correlation: engine.Correlation{TraceID: "t"}})
	late.mask(y, engine.OpenAIChat, chatRequest(email, false))
	if b := y.BindAttempt(bg, "exec-7"); !b.Bound {
		t.Fatal(b.Fault)
	}
	y.Restore(bg, jsonInfo(engine.OpenAIChat), []byte(chatResponse("x")))
	if late.sink.last(t, engine.EventRequest).Correlation.AttemptID != "" || late.sink.last(t, engine.EventResponse).Correlation.AttemptID != "exec-7" {
		t.Fatal("attempt identity derived or lost")
	}
}

func typedDiagnostics(t *testing.T) {
	bad := strings.Replace(inventoryRule, "pattern: 'INV-[0-9]+'", "pattern: 'INV-[0-9'", 1)
	_, err := engine.Compile(bg, engine.PolicySpec{Budget: engine.DefaultBudget(), Layers: []engine.Layer{{Name: "team.yaml", YAML: []byte(bad)}}})
	var f *engine.Fault
	if !errors.As(err, &f) || f.Code != engine.CodeInvalidPolicy || len(f.Diagnostics) != 1 {
		t.Fatalf("compile fault: %v", err)
	}
	d := f.Diagnostics[0]
	if d.Code != "invalid_regex" || d.File != "team.yaml" || d.Rule != "inventory" || d.Message == "" {
		t.Fatalf("diagnostic: %+v", d)
	}
	_, err = engine.Compile(bg, engine.PolicySpec{Budget: engine.BudgetPolicy{}})
	errors.As(err, &f)
	if len(f.Diagnostics) < 10 || f.Diagnostics[0].Field == "" || f.Diagnostics[0].Rule != "" || f.Diagnostics[0].File != "" {
		t.Fatalf("budget diagnostics: %+v", f.Diagnostics)
	}
	w := newWorld(t)
	e := evaluate(t, w, nil, engine.EvaluationRequest{Kind: engine.EvaluateEditor, Editor: &engine.EditorRequest{RuleYAML: []byte("id: x\npattern: '('\n")}}).Editor
	if e.Valid || len(e.Diagnostics) != 1 || e.Diagnostics[0].Code == "" || e.Diagnostics[0].File != "" {
		t.Fatalf("editor diagnostics: %+v", e.Diagnostics)
	}
}

func controlPolicyRevision(t *testing.T) {
	w := newWorld(t)
	rev := w.eng.Status().Revision
	if rev == "" || rev != w.pol.Revision() {
		t.Fatal("status revision")
	}
	if _, err := engine.Compile(bg, engine.PolicySpec{Budget: engine.DefaultBudget(), Layers: []engine.Layer{{Name: "x.yaml", YAML: []byte("version: 4\nrules: [{id: ''}]")}}}); err == nil {
		t.Fatal("invalid candidate compiled")
	}
	if w.eng.Reload(bg, &engine.Policy{}) == nil || w.eng.Reload(bg, nil) == nil {
		t.Fatal("uncompiled policy reloaded")
	}
	if w.eng.Status().Revision != rev {
		t.Fatal("failed reload changed the revision")
	}
	spec := w.spec
	spec.Budget.OutputBytes--
	other := compile(t, spec)
	if other.Revision() == rev {
		t.Fatal("revision does not cover settings")
	}
	same := compile(t, w.spec)
	if same.Revision() != rev {
		t.Fatal("revision is not deterministic")
	}
	if err := w.eng.Reload(bg, other); err != nil || w.eng.Status().Revision != other.Revision() {
		t.Fatal("reload did not publish")
	}
}

func providerCredentials(t *testing.T) {
	const token = "sk-proj-Zx9QmW4tLr8vKp2NcY7bHd5sGf3jTq6aEu1oIx0z"
	body := `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"mail ` + email + `"}],` +
		`"mcp_servers":[{"type":"url","url":"https://mcp.test/sse","name":"crm","authorization_token":"` + token + `"}]}`
	for _, capture := range []engine.CaptureMode{engine.CaptureOriginals, engine.CaptureRedacted} {
		w := newWorld(t, withSpec(func(s *engine.PolicySpec) {
			s.Capture = engine.CapturePolicy{Mode: capture, MaxBodyBytes: 1 << 20, MaxFindings: 100, IncludeFindingValues: true}
		}))
		x := w.begin(engine.Claude, false)
		r := w.mask(x, engine.Claude, body)
		if !strings.Contains(string(r.Body), `"authorization_token":"`+token+`"`) || strings.Contains(string(r.Body), email) {
			t.Fatalf("provider body: %s", r.Body)
		}
		ev := w.sink.last(t, engine.EventRequest)
		for _, b := range []engine.CapturedBody{ev.Capture.OriginalRequest, ev.Capture.ProtectedRequest} {
			if strings.Contains(string(b.Body), token) || b.Available && !strings.Contains(string(b.Body), `"authorization_token":"[provider_credential]"`) {
				t.Fatalf("capture %d keeps the credential: %s", capture, b.Body)
			}
		}
		if capture == engine.CaptureOriginals && !ev.Capture.OriginalRequest.Available {
			t.Fatal("originals: the original request was not kept")
		}
		for _, f := range ev.Findings {
			if strings.Contains(f.Original, token) || strings.Contains(f.Path, "authorization") {
				t.Fatalf("finding on the credential: %+v", f)
			}
		}
	}
	block := newWorld(t, withSpec(func(s *engine.PolicySpec) { s.ProviderCredentials = engine.ProviderCredentialsBlock }))
	x := block.begin(engine.Claude, false)
	r := x.Mask(bg, doc(engine.Claude, body))
	if r.Action != engine.Reject || r.Fault == nil || r.Fault.Code != engine.CodeProviderCredential || r.Body != nil {
		t.Fatalf("block: %+v", r)
	}
	if b := block.sink.last(t, engine.EventRequest).Capture.OriginalRequest; strings.Contains(string(b.Body), token) {
		t.Fatalf("refused request journaled with the credential: %s", b.Body)
	}
	clean := block.begin(engine.Claude, false)
	block.mask(clean, engine.Claude, `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}`)
	if _, err := engine.Compile(bg, engine.PolicySpec{Budget: engine.DefaultBudget(), ProviderCredentials: "ask"}); err == nil {
		t.Fatal("unknown provider_credentials policy compiled")
	}
}

func jsonArrayDocument(t *testing.T) {
	body := `[{"message":"mail ` + email + `","tags":["` + email + `"]}]`

	// MaskMode: masks strings in array, returns valid JSON array, response passes through unrestored.
	w := newWorld(t)
	br := w.eng.Begin(bg, engine.BeginRequest{
		Scope:      engine.Scope{Tenant: "t", Client: "c"},
		Format:     engine.JSON,
		Operation:  engine.Store,
		EndpointID: "datadog-logs",
	})
	if br.Fault != nil {
		t.Fatalf("Begin(json/store): %+v", br.Fault)
	}
	res := br.Exchange.Mask(bg, engine.Document{Format: engine.JSON, Operation: engine.Store, Body: []byte(body)})
	if res.Fault != nil || res.Action != engine.ForwardProtected || !res.Changed || !res.Coverage.Complete {
		t.Fatalf("Mask(json array): %+v", res)
	}
	if strings.Contains(string(res.Body), email) {
		t.Fatalf("masked array still contains email: %s", res.Body)
	}
	var parsed []map[string]any
	if err := json.Unmarshal(res.Body, &parsed); err != nil || len(parsed) != 1 {
		t.Fatalf("masked body is not a valid JSON array: %v (%s)", err, res.Body)
	}
	ev := w.sink.last(t, engine.EventRequest)
	seenPaths := map[string]bool{}
	for _, f := range ev.Findings {
		seenPaths[f.Path] = true
	}
	if len(seenPaths) != 2 || !seenPaths["/0/message"] || !seenPaths["/0/tags/0"] {
		t.Fatalf("finding paths = %v, want /0/message and /0/tags/0", seenPaths)
	}
	rr := br.Exchange.Restore(bg, engine.ResponseInfo{Format: engine.JSON, StatusCode: 200, Framing: engine.JSONDocument, MediaType: "application/json"}, []byte(`{"ok":true}`))
	if rr.Fault != nil || rr.Action != engine.Deliver || rr.Changed {
		t.Fatalf("Restore(json/store): %+v", rr)
	}
	br.Exchange.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded, StatusCode: 200})

	// Empty array is clean.
	emptyEx := w.eng.Begin(bg, engine.BeginRequest{Scope: engine.Scope{Tenant: "t", Client: "c"}, Format: engine.JSON, Operation: engine.Store, EndpointID: "datadog-logs"}).Exchange
	emptyRes := emptyEx.Mask(bg, engine.Document{Format: engine.JSON, Operation: engine.Store, Body: []byte(`[]`)})
	if emptyRes.Fault != nil || emptyRes.Action != engine.ForwardProtected || emptyRes.Changed || !emptyRes.Coverage.Complete {
		t.Fatalf("Mask([]): %+v", emptyRes)
	}
	emptyEx.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded, StatusCode: 200})

	// RedactMode & ObserveMode.
	for _, mode := range []engine.Mode{engine.RedactMode, engine.ObserveMode} {
		wm := newWorld(t, withSpec(func(s *engine.PolicySpec) { s.Mode = mode }))
		ex := wm.eng.Begin(bg, engine.BeginRequest{Scope: engine.Scope{Tenant: "t", Client: "c"}, Format: engine.JSON, Operation: engine.Store, EndpointID: "datadog-logs"}).Exchange
		r := ex.Mask(bg, engine.Document{Format: engine.JSON, Operation: engine.Store, Body: []byte(body)})
		if mode == engine.RedactMode {
			if r.Fault != nil || r.Action != engine.ForwardProtected || !r.Changed || strings.Contains(string(r.Body), email) {
				t.Fatalf("redact array: %+v (%s)", r, r.Body)
			}
		} else {
			if r.Fault != nil || r.Action != engine.ForwardObserved || r.Changed || r.Coverage.FieldsProtected != 0 {
				t.Fatalf("observe array: %+v", r)
			}
		}
		ex.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded, StatusCode: 200})
	}

	// Malformed JSON and primitives under engine.JSON stay CodeUnsupported + invalid_json.
	for _, bad := range []string{`[`, `"` + email + `"`, `42`, `null`} {
		ex := w.eng.Begin(bg, engine.BeginRequest{Scope: engine.Scope{Tenant: "t", Client: "c"}, Format: engine.JSON, Operation: engine.Store, EndpointID: "datadog-logs"}).Exchange
		r := ex.Mask(bg, engine.Document{Format: engine.JSON, Operation: engine.Store, Body: []byte(bad)})
		if r.Action != engine.Reject || r.Fault == nil || r.Fault.Code != engine.CodeUnsupported || r.Fault.Reason != "invalid_json" {
			t.Fatalf("bad JSON %q: %+v", bad, r)
		}
		ex.Finish(bg, engine.Delivery{Outcome: engine.DeliveryRejected})
	}

	// Top-level arrays are refused for all LLM formats and for EvaluatePrivateCopy.
	for _, format := range []engine.Format{engine.OpenAIChat, engine.OpenAIResponses, engine.Claude, engine.Gemini} {
		ex := w.begin(format, false)
		r := ex.Mask(bg, doc(format, `[{"role":"user","content":"hi"}]`))
		if r.Action != engine.Reject || r.Fault == nil || r.Fault.Code != engine.CodeUnsupported {
			t.Fatalf("LLM format %s accepted array: %+v", format, r)
		}
		ex.Finish(bg, engine.Delivery{Outcome: engine.DeliveryRejected})
	}
	pc := w.eng.Evaluate(bg, nil, engine.EvaluationRequest{
		Kind: engine.EvaluatePrivateCopy,
		PrivateCopy: &engine.PrivateCopyRequest{
			Document:   engine.Document{Format: engine.OpenAIChat, Operation: engine.Generate, Body: []byte(`["hi"]`)},
			EndpointID: "openai-chat",
		},
	})
	if pc.Fault == nil || pc.Fault.Code != engine.CodeUnsupported {
		t.Fatalf("EvaluatePrivateCopy(openai-chat, array): %+v", pc)
	}
}
