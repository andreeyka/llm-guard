package engine_test

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine"
)

// Minimal zero-dep protobuf builders for engine integration tests.
func testPBVarint(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

func testPBBytes(fieldNum uint64, payload []byte) []byte {
	out := testPBVarint(nil, (fieldNum<<3)|2)
	out = testPBVarint(out, uint64(len(payload)))
	return append(out, payload...)
}

func testPBString(fieldNum uint64, s string) []byte {
	return testPBBytes(fieldNum, []byte(s))
}

func testPBFixed64(fieldNum, val uint64) []byte {
	out := testPBVarint(nil, (fieldNum<<3)|1)
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], val)
	return append(out, b[:]...)
}

func testPBConcat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func buildOTLPLogsProto(attrVal, bodyVal string) []byte {
	kv := testPBConcat(testPBString(1, "app_attr"), testPBBytes(2, testPBString(1, attrVal)))
	resource := testPBBytes(1, kv)
	logRec := testPBConcat(
		testPBFixed64(1, 1700000000000000000),
		testPBBytes(5, testPBString(1, bodyVal)),
	)
	scopeLogs := testPBBytes(2, logRec)
	resLogs := testPBConcat(testPBBytes(1, resource), testPBBytes(2, scopeLogs))
	return testPBBytes(1, resLogs)
}

func TestOTLPScopePathsJSONAndProtobufParity(t *testing.T) {
	ruleYAML := `version: 4
rules:
  - id: otlp_body_only
    category: SECRETS
    action: enforce
    pattern: 'TOK-[A-Z0-9]{6}'
    layout:
      value: $match
      parts:
        - hide: {capture: $value, type: secret}
    scope:
      paths: ['/resourceLogs/*/scopeLogs/*/logRecords/*/body/stringValue']
`
	w := newWorld(t, withSpec(func(s *engine.PolicySpec) {
		s.Layers = []engine.Layer{{Name: "otlp.yaml", YAML: []byte(ruleYAML)}}
		s.Capture = engine.CapturePolicy{Mode: engine.CaptureOriginals, MaxBodyBytes: 1 << 20, MaxFindings: 100, IncludeFindingValues: true}
	}))

	const attrTok = "TOK-ATTR01"
	const bodyTok = "TOK-BODY02"
	jsonBody := `{"resourceLogs":[{"resource":{"attributes":[{"key":"app_attr","value":{"stringValue":"` + attrTok + `"}}]},"scopeLogs":[{"logRecords":[{"body":{"stringValue":"` + bodyTok + `"}}]}]}]}`
	protoBody := buildOTLPLogsProto(attrTok, bodyTok)

	// 1. JSON path
	exJSON := w.eng.Begin(bg, engine.BeginRequest{
		Scope:      engine.Scope{Tenant: "t", Client: "c"},
		Format:     engine.OTLPLogs,
		Operation:  engine.Store,
		EndpointID: "chatgpt-codex-otlp-logs",
	}).Exchange
	resJSON := exJSON.Mask(bg, engine.Document{Format: engine.OTLPLogs, Operation: engine.Store, MediaType: "application/json", Body: []byte(jsonBody)})
	if resJSON.Fault != nil || resJSON.Action != engine.ForwardProtected || !resJSON.Changed {
		t.Fatalf("JSON mask failed: %+v", resJSON)
	}
	if !strings.Contains(string(resJSON.Body), attrTok) || strings.Contains(string(resJSON.Body), bodyTok) {
		t.Fatalf("JSON scope.paths mismatch: %s", resJSON.Body)
	}
	evJSON := w.sink.last(t, engine.EventRequest)
	exJSON.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded, StatusCode: 200})

	// 2. Protobuf path
	exProto := w.eng.Begin(bg, engine.BeginRequest{
		Scope:      engine.Scope{Tenant: "t", Client: "c"},
		Format:     engine.OTLPLogs,
		Operation:  engine.Store,
		EndpointID: "chatgpt-codex-otlp-logs",
	}).Exchange
	resProto := exProto.Mask(bg, engine.Document{Format: engine.OTLPLogs, Operation: engine.Store, MediaType: "application/x-protobuf", Body: protoBody})
	if resProto.Fault != nil || resProto.Action != engine.ForwardProtected || !resProto.Changed || !resProto.Coverage.Complete {
		t.Fatalf("Proto mask failed: %+v", resProto)
	}
	if !bytes.Contains(resProto.Body, []byte(attrTok)) || bytes.Contains(resProto.Body, []byte(bodyTok)) {
		t.Fatalf("Proto scope.paths mismatch: attr preserved=%v body removed=%v", bytes.Contains(resProto.Body, []byte(attrTok)), !bytes.Contains(resProto.Body, []byte(bodyTok)))
	}
	evProto := w.sink.last(t, engine.EventRequest)
	if len(evJSON.Findings) != 1 || len(evProto.Findings) != 1 {
		t.Fatalf("findings count mismatch: json=%d proto=%d", len(evJSON.Findings), len(evProto.Findings))
	}
	if evJSON.Findings[0].Path != evProto.Findings[0].Path {
		t.Fatalf("path parity mismatch: json=%q proto=%q", evJSON.Findings[0].Path, evProto.Findings[0].Path)
	}
	if evProto.Findings[0].Original != bodyTok {
		t.Fatalf("finding original=%q, want %q", evProto.Findings[0].Original, bodyTok)
	}

	// Verify exact Source & Output spans in the binary protobuf payload.
	f := evProto.Findings[0]
	if f.Source == nil || f.Output == nil {
		t.Fatalf("expected non-nil Source and Output spans: %+v", f)
	}
	if string(protoBody[f.Source.Start:f.Source.End]) != bodyTok {
		t.Fatalf("Source span=%q, want %q", protoBody[f.Source.Start:f.Source.End], bodyTok)
	}
	if string(resProto.Body[f.Output.Start:f.Output.End]) != f.Replacement {
		t.Fatalf("Output span=%q, want %q", resProto.Body[f.Output.Start:f.Output.End], f.Replacement)
	}

	// Binary capture: bodies withheld, totals measured.
	if evProto.Capture == nil || !evProto.Capture.BodiesOmitted {
		t.Fatalf("expected binary BodiesOmitted=true: %+v", evProto.Capture)
	}
	if evProto.Capture.OriginalRequest.Available || !evProto.Capture.OriginalRequest.TotalBytesKnown || evProto.Capture.OriginalRequest.TotalBytes != uint64(len(protoBody)) {
		t.Fatalf("unexpected OriginalRequest capture: %+v", evProto.Capture.OriginalRequest)
	}
	if evProto.Capture.ProtectedRequest.Available || !evProto.Capture.ProtectedRequest.TotalBytesKnown || evProto.Capture.ProtectedRequest.TotalBytes != uint64(len(resProto.Body)) {
		t.Fatalf("unexpected ProtectedRequest capture: %+v", evProto.Capture.ProtectedRequest)
	}

	// Verify accepts matching MediaType and rejects JSON mismatch.
	if v := exProto.Verify(bg, engine.Document{Format: engine.OTLPLogs, Operation: engine.Store, MediaType: "application/x-protobuf", Body: resProto.Body}); !v.Verified {
		t.Fatalf("Verify matching protobuf failed: %+v", v)
	}
	if v := exProto.Verify(bg, engine.Document{Format: engine.OTLPLogs, Operation: engine.Store, MediaType: "application/json", Body: resProto.Body}); v.Verified || v.Fault == nil {
		t.Fatalf("Verify mismatched media type succeeded: %+v", v)
	}

	// Binary response is also measured without storing raw bytes.
	respBytes := []byte{0x00, 0x00, 0x00, 0x00, 0x00}
	rr := exProto.Restore(bg, engine.ResponseInfo{Format: engine.OTLPLogs, StatusCode: 200, Framing: engine.Auto, MediaType: "application/grpc"}, respBytes)
	if rr.Fault != nil || rr.Action != engine.Deliver || rr.Changed {
		t.Fatalf("Restore(otlp/grpc): %+v", rr)
	}
	evResp := w.sink.last(t, engine.EventResponse)
	if evResp.Capture.ReceivedResponse.Available || !evResp.Capture.ReceivedResponse.TotalBytesKnown || evResp.Capture.ReceivedResponse.TotalBytes != uint64(len(respBytes)) {
		t.Fatalf("unexpected ReceivedResponse capture: %+v", evResp.Capture.ReceivedResponse)
	}
	if evResp.Capture.ClientResponse.Available || !evResp.Capture.ClientResponse.TotalBytesKnown {
		t.Fatalf("unexpected ClientResponse capture: %+v", evResp.Capture.ClientResponse)
	}
	exProto.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded, StatusCode: 200})
}

func TestOTLPModesObserveRulesAndAliases(t *testing.T) {
	protoBody := buildOTLPLogsProto("ok", "contact "+email+" today")

	// Redact layer
	redactLayer := allRulesLayer(t, "mask: {mode: redact}")
	wr := newWorld(t, withSpec(func(s *engine.PolicySpec) { s.Layers = []engine.Layer{redactLayer} }))
	exR := wr.eng.Begin(bg, engine.BeginRequest{Scope: engine.Scope{Tenant: "t", Client: "c"}, Format: engine.OTLPLogs, Operation: engine.Store, EndpointID: "otlp"}).Exchange
	resR := exR.Mask(bg, engine.Document{Format: engine.OTLPLogs, Operation: engine.Store, MediaType: "application/x-protobuf", Body: protoBody})
	if resR.Fault != nil || resR.Action != engine.ForwardProtected || !resR.Changed || bytes.Contains(resR.Body, []byte(email)) {
		t.Fatalf("Redact layer proto failed: %+v", resR)
	}
	evR := wr.sink.last(t, engine.EventRequest)
	if evR.RequestFindings == 0 || evR.RedactedFindings != evR.RequestFindings {
		t.Fatalf("Redact layer counts: req=%d redacted=%d", evR.RequestFindings, evR.RedactedFindings)
	}
	exR.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded, StatusCode: 200})

	// Observe layer
	observeLayer := allRulesLayer(t, "action: observe")
	wo := newWorld(t, withSpec(func(s *engine.PolicySpec) { s.Layers = []engine.Layer{observeLayer} }))
	exO := wo.eng.Begin(bg, engine.BeginRequest{Scope: engine.Scope{Tenant: "t", Client: "c"}, Format: engine.OTLPLogs, Operation: engine.Store, EndpointID: "otlp"}).Exchange
	resO := exO.Mask(bg, engine.Document{Format: engine.OTLPLogs, Operation: engine.Store, MediaType: "application/x-protobuf", Body: protoBody})
	if resO.Fault != nil || resO.Action != engine.ForwardProtected || resO.Changed || resO.Coverage.FieldsProtected != 0 {
		t.Fatalf("Observe layer proto failed: %+v", resO)
	}
	evO := wo.sink.last(t, engine.EventRequest)
	if evO.RequestFindings != 0 || evO.ObservedFindings == 0 {
		t.Fatalf("Observe layer counts: req=%d observed=%d", evO.RequestFindings, evO.ObservedFindings)
	}
	exO.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded, StatusCode: 200})

	// ObserveRules (CoveredBy must be populated via Source spans) + alias mode (exercises literalIndex.readProto)
	ruleYAML := `version: 4
rules:
  - id: email
    override: true
    mask_mode: alias
  - id: obs_email
    action: observe
    category: PII
    pattern: '[a-z.]+@corp-example\.com'
    layout:
      value: $match
      parts:
        - hide: {capture: $value, type: email}
`
	wa := newWorld(t, withSpec(func(s *engine.PolicySpec) {
		s.Layers = []engine.Layer{{Name: "alias-obs.yaml", YAML: []byte(ruleYAML)}}
	}))
	exA := wa.eng.Begin(bg, engine.BeginRequest{Scope: engine.Scope{Tenant: "t", Client: "c"}, Format: engine.OTLPLogs, Operation: engine.Store, EndpointID: "otlp"}).Exchange
	resA := exA.Mask(bg, engine.Document{Format: engine.OTLPLogs, Operation: engine.Store, MediaType: "application/x-protobuf", Body: protoBody})
	if resA.Fault != nil || resA.Action != engine.ForwardProtected || !resA.Changed || bytes.Contains(resA.Body, []byte(email)) {
		t.Fatalf("Alias + ObserveRules proto failed: %+v", resA)
	}
	evA := wa.sink.last(t, engine.EventRequest)
	var sawObservedCovered bool
	for _, f := range evA.Findings {
		if f.Observed && f.RuleID == "obs_email" && f.CoveredBy != "" {
			sawObservedCovered = true
		}
	}
	if !sawObservedCovered {
		t.Fatalf("expected observed rule to have CoveredBy set; findings=%+v", evA.Findings)
	}
	exA.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded, StatusCode: 200})
}

func TestOTLPValidationBudgetAndEvaluate(t *testing.T) {
	w := newWorld(t)

	// Begin rejects restored operations (Generate, Complete) for all OTLP formats.
	for _, f := range []engine.Format{engine.OTLPLogs, engine.OTLPMetrics, engine.OTLPTraces} {
		for _, op := range []engine.Operation{engine.Generate, engine.Complete} {
			br := w.eng.Begin(bg, engine.BeginRequest{Scope: engine.Scope{Tenant: "t", Client: "c"}, Format: f, Operation: op, EndpointID: "otlp"})
			if br.Fault == nil || br.Fault.Code != engine.CodeInvalidInput {
				t.Fatalf("Begin(%s, %s) accepted: %+v", f, op, br)
			}
		}
	}

	// Non-OTLP format rejects application/x-protobuf and withholds binary body.
	wCap := newWorld(t, withSpec(func(s *engine.PolicySpec) {
		s.Capture = engine.CapturePolicy{Mode: engine.CaptureOriginals, MaxBodyBytes: 1 << 20, MaxFindings: 100}
	}))
	exBad := wCap.begin(engine.OpenAIChat, false)
	rawBin := buildOTLPLogsProto("k", email)
	rBad := exBad.Mask(bg, engine.Document{Format: engine.OpenAIChat, Operation: engine.Generate, MediaType: "application/x-protobuf", Body: rawBin})
	if rBad.Action != engine.Reject || rBad.Fault == nil || rBad.Fault.Code != engine.CodeInvalidInput {
		t.Fatalf("non-OTLP accepted protobuf: %+v", rBad)
	}
	if ev := wCap.sink.last(t, engine.EventRequest); ev.Capture.OriginalRequest.Available {
		t.Fatalf("binary bytes leaked into OriginalRequest capture on rejected non-OTLP")
	}
	exBad.Finish(bg, engine.Delivery{Outcome: engine.DeliveryRejected})

	// WorkBudget limits reject protobuf cleanly.
	wb := newWorld(t, withSpec(func(s *engine.PolicySpec) {
		s.Budget.OutputBytes = 4
	}))
	exB := wb.eng.Begin(bg, engine.BeginRequest{Scope: engine.Scope{Tenant: "t", Client: "c"}, Format: engine.OTLPLogs, Operation: engine.Store, EndpointID: "otlp"}).Exchange
	rB := exB.Mask(bg, engine.Document{Format: engine.OTLPLogs, Operation: engine.Store, MediaType: "application/x-protobuf", Body: rawBin})
	if rB.Action != engine.Reject || rB.Fault == nil || rB.Fault.Code != engine.CodeWorkBudget {
		t.Fatalf("expected CodeWorkBudget, got %+v", rB)
	}
	exB.Finish(bg, engine.Delivery{Outcome: engine.DeliveryRejected})

	// Evaluate: Examples works on OTLP protobuf; HitExample refuses binary.
	protoDoc := engine.Document{Format: engine.OTLPLogs, Operation: engine.Store, MediaType: "application/x-protobuf", Body: rawBin}
	exRes := w.eng.Evaluate(bg, nil, engine.EvaluationRequest{
		Kind: engine.EvaluateExamples,
		Examples: &engine.ExamplesRequest{
			Cases: []engine.ExampleCase{{Name: "proto-email", Document: protoDoc, EndpointID: "otlp", WantMatch: true}},
		},
	})
	if !exRes.Accepted || len(exRes.Examples) != 1 || !exRes.Examples[0].Passed {
		t.Fatalf("EvaluateExamples on OTLP protobuf failed: %+v", exRes)
	}

	hitRes := w.eng.Evaluate(bg, nil, engine.EvaluationRequest{
		Kind: engine.EvaluateExamples,
		Examples: &engine.ExamplesRequest{
			Hit: &engine.HitExampleRequest{
				Document:     protoDoc,
				EndpointID:   "otlp",
				Path:         "/resourceLogs/0/scopeLogs/0/logRecords/0/body/stringValue",
				RuleID:       "email",
				Hit:          engine.Span{Start: 0, End: len(email)},
				ContextBytes: 64,
			},
		},
	})
	if hitRes.Accepted || hitRes.Fault == nil || hitRes.Fault.Code != engine.CodeInvalidInput {
		t.Fatalf("HitExample accepted binary protobuf: %+v", hitRes)
	}
}
