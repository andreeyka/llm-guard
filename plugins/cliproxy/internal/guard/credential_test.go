package guard

import (
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

var (
	credA   = &credentialIdentity{ID: "cred_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Provider: "openai-compatibility", Namespace: "openai-compatibility/fake@http://up/v1", Attempt: 1}
	credB   = &credentialIdentity{ID: "cred_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Provider: "openai-compatibility", Namespace: "openai-compatibility/fake@http://up/v1", Attempt: 1}
	credBad = &credentialIdentity{ID: "cred_dddddddddddddddddddddddddddddddd", Provider: "openai-compatibility", Namespace: "openai-compatibility/fake@http://up/v1", Attempt: 1}
)

// The history Backend is namespace#credential_id of the serving attempt:
// two credentials have isolated histories, and a continuation served by
// another credential than its parent is a terminal refusal.
func TestCredentialIsolatesHistory(t *testing.T) {
	h := newRealHarness(t, "")
	h.host.credential = credA
	out, payload, perr := h.responsesTurn("r1", "token "+secret+" please", "", "resp_1")
	if perr != nil || out.Terminate || !contains(payload, secret) {
		t.Fatalf("turn 1: %+v %v", out, perr)
	}
	previousMarker = markerRE.FindString(string(out.Body))
	defer func() { previousMarker = "" }()

	// Same credential: the parent is found and restored.
	_, payload, perr = h.responsesTurn("r2", "again", "resp_1", "resp_2")
	if perr != nil || !contains(payload, secret) {
		t.Fatalf("continuation on the same credential: %v %s", perr, payload)
	}
	if st := h.p.Status(); st.History.Identity != identityHost || st.History.Warning != "" {
		t.Fatalf("status: %+v", st.History)
	}

	// Another credential serves the continuation: terminal refusal, nothing delivered.
	h.host.credential = credB
	_, payload, perr = h.responsesTurn("r3", "again", "resp_1", "resp_3")
	if perr == nil || perr.HTTPStatus != 409 || !strings.Contains(perr.Message, codeCredentialMismatch) || payload != nil {
		t.Fatalf("continuation on another credential: %+v %s", perr, payload)
	}
}

// Credential failover on the interceptor path: each attempt has its own
// identity and the history is kept under the last one.
func TestCredentialFailoverKeepsLastAttempt(t *testing.T) {
	h := newRealHarness(t, "")
	before := h.before("r1", "openai-response", meta("r1"))
	_ = before
	after := func(cred *credentialIdentity, attempt string) pluginapi.RequestInterceptResponse {
		md := meta("r1", mdAttempt, attempt, mdCredentialID, cred.ID, mdCredentialNamespace, cred.Namespace)
		var out pluginapi.RequestInterceptResponse
		h.call(pluginabi.MethodRequestInterceptAfter, interceptRequest{RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID: "r1", SourceFormat: "openai-response", CallerScope: "scope-1", Metadata: md}}, &out)
		return out
	}
	after(credBad, "1")
	after(credA, "2")
	e := h.p.table.get(keyOf(meta("r1"), "scope-1"))
	if r := e.route(); r.served != credA.backend(e.format) || r.source != identityHost {
		t.Fatalf("history not under the last attempt: %+v", r)
	}
	if h.p.counters.get("attempt_unbound:attempt_mismatch") != 1 {
		t.Fatalf("%v", h.p.counters.snapshot())
	}
}

// A fallback continuation selected onto another credential is terminated
// for that credential only, so CPA can try the next one.
func TestCredentialMismatchOnInterceptorPathTerminatesCredential(t *testing.T) {
	h := newRealHarness(t, "")
	h.host.credential = credA
	out, _, _ := h.responsesTurn("r1", "token "+secret+" please", "", "resp_1")
	previousMarker = markerRE.FindString(string(out.Body))
	defer func() { previousMarker = "" }()
	body := mustJSON(map[string]any{"model": "echo", "input": "again", "previous_response_id": "resp_1"})
	h.call(pluginabi.MethodRequestInterceptBefore, interceptRequest{RequestInterceptRequest: pluginapi.RequestInterceptRequest{
		RequestID: "r2", SourceFormat: "openai-response", Body: body, CallerScope: "scope-1", Metadata: meta("r2")}}, &out)
	if out.Terminate {
		t.Fatalf("parent not found: %s", out.ResponseBody)
	}
	var term pluginapi.RequestInterceptResponse
	h.call(pluginabi.MethodRequestInterceptAfter, interceptRequest{RequestInterceptRequest: pluginapi.RequestInterceptRequest{
		RequestID: "r2", SourceFormat: "openai-response", CallerScope: "scope-1",
		Metadata: meta("r2", mdAttempt, "1", mdCredentialID, credB.ID, mdCredentialNamespace, credB.Namespace)}}, &term)
	if !term.Terminate || term.TerminateScope != "credential" || term.StatusCode != 409 {
		t.Fatalf("%+v", term)
	}
	var ok pluginapi.RequestInterceptResponse
	h.call(pluginabi.MethodRequestInterceptAfter, interceptRequest{RequestInterceptRequest: pluginapi.RequestInterceptRequest{
		RequestID: "r2", SourceFormat: "openai-response", CallerScope: "scope-1",
		Metadata: meta("r2", mdAttempt, "2", mdCredentialID, credA.ID, mdCredentialNamespace, credA.Namespace)}}, &ok)
	if ok.Terminate {
		t.Fatalf("the parent's credential was refused: %+v", ok)
	}
}

// Stock CPA attests nothing: history.backend is the explicit fallback, with
// a warning on the status page; without it continuations are refused.
func TestManualBackendFallbackOnStockCPA(t *testing.T) {
	h := newRealHarness(t, "history: {backend: acct-1}\n")
	out, _, _ := h.responsesTurn("r1", "token "+secret+" please", "", "resp_1")
	previousMarker = markerRE.FindString(string(out.Body))
	defer func() { previousMarker = "" }()
	_, payload, perr := h.responsesTurn("r2", "again", "resp_1", "resp_2")
	if perr != nil || !contains(payload, secret) {
		t.Fatalf("manual continuation: %v %s", perr, payload)
	}
	st := h.p.Status().History
	if st.Identity != identityManual || st.Warning == "" {
		t.Fatalf("no manual-backend warning: %+v", st)
	}
}

// Attested Backends survive a restart (data_dir/history-backends), so a
// continuation finds a parent published before the restart.
func TestKnownBackendsPersist(t *testing.T) {
	dir := t.TempDir()
	s, err := newCredentialStore(nil, dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.remember("ns#cred_1/openai-responses"); err != nil {
		t.Fatal(err)
	}
	s2, err := newCredentialStore(nil, dir, "manual")
	if err != nil {
		t.Fatal(err)
	}
	got := s2.candidates("openai-responses")
	if len(got) != 2 || got[0] != "ns#cred_1/openai-responses" || got[1] != "manual/openai-responses" {
		t.Fatalf("%v", got)
	}
}
