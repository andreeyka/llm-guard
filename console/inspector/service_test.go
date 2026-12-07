package inspector

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/policyctl"
	"github.com/andreeyka/llm-guard/console/policyctl/policyctltest"
	"github.com/andreeyka/llm-guard/console/policystore"
	"github.com/andreeyka/llm-guard/engine"
)

const (
	instance   = "proxy-test"
	consoleKey = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
)

// hexKey is the test credential: the host's access.Key compares the decoded
// bytes by digest, which equal hex strings model exactly.
type hexKey string

func (k hexKey) Match(presented string) bool {
	return subtle.ConstantTimeCompare([]byte(k), []byte(strings.ToLower(presented))) == 1
}

func (k hexKey) Derive(label string) []byte {
	m := hmac.New(sha256.New, []byte(k))
	m.Write([]byte(label))
	return m.Sum(nil)
}

type serviceFixture struct {
	t     *testing.T
	svc   *Services
	store *journal.Store
	ctl   *policyctl.Controller
}

func (f *serviceFixture) revision() string { return string(f.ctl.Current().DefaultPolicy.Revision()) }

func newController(t *testing.T) *policyctl.Controller {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ctl, err := policyctl.Open(context.Background(), policyctl.Config{DataDir: dir, Bootstrap: policyctl.Bootstrap{RuleSets: policyctltest.Builtin(t)},
		Host: policyctl.HostCapabilities{HostKind: policyctl.HostMITMProxy, SupportsOnUnsupported: true, SupportsFileOperations: true, SupportsTelemetryPolicy: true}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ctl.Close() })
	return ctl
}

func newServiceFixture(t *testing.T) *serviceFixture {
	t.Helper()
	store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	ctl := newController(t)
	rev := string(ctl.Current().DefaultPolicy.Revision())
	now := time.Now()
	for _, r := range []journal.Record{
		{ID: "masked", Status: "masked", Endpoint: "openai", Format: "openai-chat", Method: "POST", Path: "/v1/chat/completions", Revision: rev, Mode: "mask",
			Started: now, Finished: now, RequestFindings: new(int64(1)),
			OriginalRequest: journal.Body{Text: `{"messages":[{"role":"user","content":"mail ada@lab.test"}]}`, Available: true},
			SentRequest:     journal.Body{Text: `{"messages":[{"role":"user","content":"mail <EMAIL_1>"}]}`, Available: true},
			Hits:            []journal.Hit{{ID: "h1", RuleID: "email", Revision: rev, Direction: "request", Type: "email", Original: "ada@lab.test", Replacement: "<EMAIL_1>", Path: "/messages/0/content", Start: 40, End: 52, OutputStart: 40, OutputEnd: 49, DecodedStart: 5, DecodedEnd: 17, Value: "0123456789abcdef"}},
			RuleYAML:        map[string]string{"email": ctl.Current().RuleSources()["email"]}},
		{ID: "blocked", Status: "blocked", Endpoint: "openai", Format: "openai-chat", Started: now.Add(-time.Second), Finished: now.Add(-time.Second), Reason: "budget"},
	} {
		if err := store.Put(context.Background(), r); err != nil {
			t.Fatal(err)
		}
	}
	status := func() Status {
		return Status{StoreOriginals: true, StoreBodies: true, BodyLimitBytes: journal.BodyLimit, RetentionSeconds: 3600}
	}
	svc := NewServices(instance, "mitmproxy", store, status, WithPolicy(ctl), WithAnalytics(store, true, true))
	return &serviceFixture{t: t, svc: svc, store: store, ctl: ctl}
}

func as(t *testing.T, scopes ...console.Scope) context.Context {
	t.Helper()
	ctx, err := console.WithPrincipal(context.Background(), console.Principal{Subject: "tester", Model: console.ModelL, InstanceID: instance, Scopes: scopes})
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

var meta = console.Meta{Schema: console.SchemaV1, InstanceID: instance}

func mutation(ver int64) console.PolicyMutation {
	return console.PolicyMutation{Meta: meta, ExpectedVersion: ver}
}

func TestServicesAuthorizeMetaAndScopes(t *testing.T) {
	f := newServiceFixture(t)
	if _, err := f.svc.Status(context.Background(), console.Request{Meta: meta}); !errors.Is(err, console.ErrUnauthenticated) {
		t.Fatal("anonymous call:", err)
	}
	read := as(t, console.ScopeRead)
	if _, err := f.svc.Status(read, console.Request{}); !errors.Is(err, console.ErrUnsupportedSchema) {
		t.Fatal("zero schema:", err)
	}
	if _, err := f.svc.Status(read, console.Request{Meta: console.Meta{Schema: 1, InstanceID: "other"}}); !errors.Is(err, console.ErrForbidden) {
		t.Fatal("other instance:", err)
	}
	if _, err := f.svc.Flow(read, console.FlowRequest{Meta: meta, Flow: "masked", Reveal: true}); !errors.Is(err, console.ErrForbidden) {
		t.Fatal("reveal without scope:", err)
	}
	if _, err := f.svc.HitSnippet(read, console.SnippetRequest{FlowRequest: console.FlowRequest{Meta: meta, Flow: "masked"}, Hit: "h1"}); !errors.Is(err, console.ErrForbidden) {
		t.Fatal("snippet without reveal:", err)
	}
	h, err := f.svc.Status(read, console.Request{Meta: meta})
	if err != nil || h.HostKind != "mitmproxy" || !h.Capture.StoreOriginals || h.PolicyVersion != 1 ||
		h.RuleControl || !h.HostCapabilities.SupportsOnUnsupported || h.CompiledRevision != "" || h.Meta != meta {
		t.Fatalf("%+v %v", h, err)
	}
	if h, _ := f.svc.Status(as(t, console.ScopeRead, console.ScopeEdit, console.ScopeReveal), console.Request{Meta: meta}); !h.RuleControl || h.CompiledRevision == "" {
		t.Fatalf("editor status %+v", h)
	}
	caps, err := f.svc.Capabilities(read, console.Request{Meta: meta})
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range caps.Operations {
		if op == console.OpBuilderSave || op == console.OpBuilderBacktest || op == console.OpPolicySecuritySet || op == console.OpRuleSetsManifest {
			t.Fatalf("read principal offered %s", op)
		}
	}
	// A manifest fetch sends the variable named by token_env to the caller's
	// URL: a reader must not reach it, or any host variable leaves the host.
	t.Setenv("LLM_GUARD_TEST_HOST_SECRET", "host-s3cr3t")
	var leaked atomic.Bool
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked.Store(true) }))
	defer sink.Close()
	manifest := console.ManifestRequest{PolicyMutation: mutation(1), URL: sink.URL + "/manifest.yaml", TokenEnv: "LLM_GUARD_TEST_HOST_SECRET"}
	if _, err := f.svc.RuleSetManifest(read, manifest); !errors.Is(err, console.ErrForbidden) || leaked.Load() {
		t.Fatalf("manifest as reader: %v, request sent: %v", err, leaked.Load())
	}
	if !caps.Replay || !slices.Contains(caps.Operations, console.OpPolicyGet) {
		t.Fatalf("capabilities %+v", caps)
	}
	if _, err := f.svc.SetRuleAction(read, console.RuleActionRequest{PolicyMutation: mutation(1), Rules: []string{"email"}, Action: "observe"}); !errors.Is(err, console.ErrForbidden) {
		t.Fatal("mutation as reader:", err)
	}
	bare := NewServices(instance, "mitmproxy", f.store, nil)
	if caps, err := bare.Capabilities(read, console.Request{Meta: meta}); err != nil || caps.Replay || slices.Contains(caps.Operations, console.OpPolicyGet) {
		t.Fatal("policy offered without a control plane", err)
	}
	if _, err := bare.Policy(read, console.Request{Meta: meta}); !errors.Is(err, console.ErrNotFound) {
		t.Fatal("policy without control plane:", err)
	}
}

func TestServicesPolicyMutationsAreCompareAndSet(t *testing.T) {
	f := newServiceFixture(t)
	edit := as(t, console.ScopeRead, console.ScopeEdit)
	v, err := f.svc.Policy(as(t, console.ScopeRead), console.Request{Meta: meta})
	if err != nil || v.Version != 1 || v.Meta != meta || v.CompiledRuleCount < 300 || v.HostKind != "mitmproxy" {
		t.Fatalf("policy %+v %v", v.Version, err)
	}
	if _, err := f.svc.SetGroupAction(edit, console.GroupActionRequest{PolicyMutation: mutation(7), Group: "pii", Action: "observe"}); !errors.Is(err, console.ErrConflict) {
		t.Fatal("stale version:", err)
	}
	v, err = f.svc.SetGroupAction(edit, console.GroupActionRequest{PolicyMutation: mutation(1), Group: "pii", Action: "observe"})
	if err != nil || v.Version != 2 || v.Policy.GroupOverrides["pii"] != "observe" {
		t.Fatalf("group action %+v %v", v, err)
	}
	if h, _ := f.svc.Status(edit, console.Request{Meta: meta}); h.PolicyVersion != 2 {
		t.Fatalf("status after group action %+v", h)
	}
	if _, err := f.svc.SetRuleAction(edit, console.RuleActionRequest{PolicyMutation: mutation(2), Rules: []string{"email"}, Action: "observe"}); err != nil {
		t.Fatal(err)
	}
	cat, err := f.svc.Catalog(as(t, console.ScopeRead), console.Request{Meta: meta})
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(cat.Rules, func(r console.CatalogRule) bool { return r.ID == "email" })
	if i < 0 || cat.Rules[i].EffectiveAction != "observe" || cat.Rules[i].Override != "observe" || cat.Rules[i].Hits != 1 || cat.Version != 3 {
		t.Fatalf("catalog email %+v", cat.Rules[i])
	}
	if _, err := f.svc.SetRuleAction(edit, console.RuleActionRequest{PolicyMutation: mutation(3), Rules: []string{"email"}, Action: "bogus"}); !errors.Is(err, console.ErrInvalid) {
		t.Fatal("invalid action:", err)
	}
	exp, err := f.svc.Export(as(t, console.ScopeRead), console.Request{Meta: meta})
	if err != nil || exp.Format != "yaml" || exp.Version != 3 {
		t.Fatalf("export %+v %v", exp, err)
	}
	if _, err := f.svc.SetRuleAction(edit, console.RuleActionRequest{PolicyMutation: mutation(3), Rules: []string{"email"}, Action: ""}); err != nil {
		t.Fatal(err)
	}
	if v, err := f.svc.Import(edit, console.ImportRequest{PolicyMutation: mutation(4), Data: exp.Data}); err != nil || v.Version != 5 || v.Policy.RuleOverrides["email"] != "observe" {
		t.Fatalf("import %+v %v", v, err)
	}
	health, err := f.svc.RulesHealth(as(t, console.ScopeRead), console.RulesHealthRequest{Meta: meta})
	if err != nil || health.TotalRules < 300 || health.Meta != meta {
		t.Fatalf("health %+v %v", health.TotalRules, err)
	}
	sets, err := f.svc.RuleSets(as(t, console.ScopeRead), console.Request{Meta: meta})
	if err != nil || len(sets.Items) != 3 || !sets.Items[0].Status.Loaded {
		t.Fatalf("rule-sets %+v %v", sets, err)
	}
}

func TestServicesBuilderAndExceptions(t *testing.T) {
	f := newServiceFixture(t)
	edit := as(t, console.ScopeRead, console.ScopeEdit)
	rule := policystore.CustomRule{ID: "inv_code", Category: "SECRETS", Action: "enforce",
		Recipe: policystore.RuleRecipe{Kind: policystore.KindTokenPrefix, TokenPrefix: &policystore.TokenPrefixRecipe{Prefixes: []string{"INV-"}, Charset: policystore.CharsetDigits, MinLen: 6}}}
	prev, err := f.svc.PreviewCustomRule(edit, console.BuilderPreviewRequest{PolicyMutation: mutation(1), Rule: rule, Sample: "pay INV-424242 now"})
	if err != nil || !prev.Valid || len(prev.Playground.RuleFindings) != 1 || prev.Meta != meta {
		t.Fatalf("preview %+v %v", prev, err)
	}
	if _, err := f.svc.SaveCustomRule(edit, console.CustomRuleSaveRequest{PolicyMutation: mutation(1), Rule: rule}); err != nil {
		t.Fatal(err)
	}
	list, err := f.svc.CustomRules(as(t, console.ScopeRead), console.Request{Meta: meta})
	if err != nil || len(list.Items) != 1 || list.Version != 2 {
		t.Fatalf("custom rules %+v %v", list, err)
	}
	bt, err := f.svc.BacktestCustomRule(as(t, console.ScopeRead, console.ScopeEdit, console.ScopeReveal), console.BuilderBacktestRequest{PolicyMutation: mutation(2), Rule: rule, Limit: 50})
	if err != nil || bt.ScannedFlows != 1 || len(bt.Deltas) == 0 || bt.Deltas[0].RuleID != "inv_code" {
		t.Fatalf("backtest %+v %v", bt, err)
	}
	if _, err := f.svc.BacktestCustomRule(edit, console.BuilderBacktestRequest{PolicyMutation: mutation(2), Rule: rule}); !errors.Is(err, console.ErrForbidden) {
		t.Fatal("backtest without reveal:", err)
	}
	if _, err := f.svc.SaveException(edit, console.ExceptionSaveRequest{PolicyMutation: mutation(2), Exception: policystore.PolicyException{Value: "ada@lab.test", Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	ex, err := f.svc.Exceptions(as(t, console.ScopeRead), console.Request{Meta: meta})
	if err != nil || len(ex.Items) == 0 || ex.Version != 3 {
		t.Fatalf("exceptions %+v %v", ex, err)
	}
	if _, err := f.svc.DeleteCustomRule(edit, console.IDRequest{PolicyMutation: mutation(3), ID: "inv_code"}); err != nil {
		t.Fatal(err)
	}
	m, err := f.svc.BuilderMeta(as(t, console.ScopeRead), console.Request{Meta: meta})
	if err != nil || len(m.RecipeKinds) != 6 || len(m.Checks) == 0 {
		t.Fatalf("builder meta %+v %v", m, err)
	}
}

func TestContractTransport(t *testing.T) {
	f := newServiceFixture(t)
	id := console.LocalIdentity{Credential: hexKey(consoleKey), Subject: "admin", InstanceID: instance, Grants: []console.Scope{console.ScopeRead}}
	h, err := f.svc.ContractHandler("/console/", BearerL(id))
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, target, body string, bearer bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		if method != http.MethodGet {
			r.Header.Set("Content-Type", "application/json")
		}
		if bearer {
			r.Header.Set("Authorization", "Bearer "+consoleKey)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	q := url.Values{"schema": {"1"}, "instance_id": {instance}, "flow": {"masked"}}
	if w := do("GET", "/console/flow?"+q.Encode(), "", false); w.Code != 401 || w.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("anonymous: %d", w.Code)
	}
	w := do("GET", "/console/flow?"+q.Encode(), "", true)
	var d console.FlowDetail
	if err := json.Unmarshal(w.Body.Bytes(), &d); w.Code != 200 || err != nil || d.ID != "masked" || d.Meta != meta {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	q.Set("reveal", "true")
	w = do("GET", "/console/flow?"+q.Encode(), "", true)
	var problem console.ErrorResponse
	if err := json.Unmarshal(w.Body.Bytes(), &problem); w.Code != 403 || err != nil || problem.Error.Code != console.CodeForbidden || problem.Meta != meta {
		t.Fatalf("reveal without scope: %d %s", w.Code, w.Body)
	}
	q.Del("reveal")
	q.Set("debug", "1")
	if w := do("GET", "/console/flow?"+q.Encode(), "", true); w.Code != 400 {
		t.Fatalf("unknown query parameter: %d", w.Code)
	}
	q.Del("debug")
	q.Set("schema", "2")
	if w := do("GET", "/console/flow?"+q.Encode(), "", true); w.Code != 400 || !strings.Contains(w.Body.String(), console.CodeUnsupportedSchema) {
		t.Fatalf("unknown schema: %d %s", w.Code, w.Body)
	}
	pq := url.Values{"schema": {"1"}, "instance_id": {instance}}
	if w := do("GET", "/console/policy?"+pq.Encode(), "", true); w.Code != 200 || !strings.Contains(w.Body.String(), `"host_kind":"mitmproxy"`) {
		t.Fatalf("policy: %d %s", w.Code, w.Body)
	}
	// A write route is mounted, but a read principal is refused on it.
	body := `{"schema":1,"instance_id":"` + instance + `","expected_version":1,"rules":["email"],"action":"observe"}`
	if w := do("PUT", "/console/rules/action", body, true); w.Code != 403 {
		t.Fatalf("write as reader: %d %s", w.Code, w.Body)
	}
	if w := do("GET", "/api/v1/status", "", true); w.Code != 404 {
		t.Fatal("contract mounted outside its base path")
	}
	// The same operations in-process.
	res, err := f.svc.Call(as(t, console.ScopeRead), console.OperationRequest{Operation: console.OpJournalFlows, Query: map[string][]string{"schema": {"1"}, "instance_id": {instance}, "limit": {"1"}}})
	var page console.Page[console.FlowSummary]
	if err != nil || res.Problem != nil || json.Unmarshal(res.Body, &page) != nil || len(page.Items) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	res, _ = f.svc.Call(as(t, console.ScopeRead), console.OperationRequest{Operation: console.OpJournalFlows, Query: map[string][]string{"schema": {"1"}, "instance_id": {instance}, "limit": {"1", "2"}}})
	if res.Problem == nil || res.Problem.Code != console.CodeInvalid {
		t.Fatalf("repeated scalar accepted: %+v", res)
	}
	edit := as(t, console.ScopeRead, console.ScopeEdit)
	res, err = f.svc.Call(edit, console.OperationRequest{Operation: console.OpRulesAction, Body: json.RawMessage(body)})
	var v console.PolicyView
	if err != nil || res.Problem != nil || json.Unmarshal(res.Body, &v) != nil || v.Version != 2 {
		t.Fatalf("rules/action: %+v %v", res, err)
	}
	// Trailing bytes after the document are refused before anything runs.
	res, _ = f.svc.Call(edit, console.OperationRequest{Operation: console.OpRulesAction, Body: json.RawMessage(strings.Replace(body, `"expected_version":1`, `"expected_version":2`, 1) + "}")})
	if res.Problem == nil || res.Problem.Code != console.CodeInvalid || f.ctl.Current().Version != 2 {
		t.Fatalf("trailing garbage accepted: %+v", res)
	}
	// DELETE takes its id from the query.
	del := `{"schema":1,"instance_id":"` + instance + `","expected_version":2}`
	res, _ = f.svc.Call(edit, console.OperationRequest{Operation: console.OpExceptionsDelete, Query: map[string][]string{"id": {"missing"}}, Body: json.RawMessage(del)})
	if res.Problem == nil || res.Problem.Code != console.CodeNotFound {
		t.Fatalf("delete by query id: %+v", res)
	}
	// A verdict names its rule in the query; the version may be a number.
	verdict := `{"schema":1,"instance_id":"` + instance + `","expected_version":2,"verdict":{"fingerprint":"0123456789abcdef","verdict":"confirmed","flow_id":"masked","hit_id":"h1"}}`
	res, _ = f.svc.Call(edit, console.OperationRequest{Operation: console.OpVerdictsSet, Query: map[string][]string{"rule": {"email"}}, Body: json.RawMessage(verdict)})
	if res.Problem != nil {
		t.Fatalf("rule-verdicts?rule=email: %+v", res.Problem)
	}
	var change console.ChangeResult
	if json.Unmarshal(res.Body, &change) != nil || change.Revision != strconv.Itoa(2) {
		t.Fatalf("verdict change %s", res.Body)
	}
	conflict := strings.Replace(verdict, `"verdict":{`, `"verdict":{"rule":"phone",`, 1)
	res, _ = f.svc.Call(edit, console.OperationRequest{Operation: console.OpVerdictsSet, Query: map[string][]string{"rule": {"email"}}, Body: json.RawMessage(conflict)})
	if res.Problem == nil || res.Problem.Code != console.CodeInvalid {
		t.Fatalf("verdict rule conflict accepted: %+v", res)
	}
}

func TestTransportValidation(t *testing.T) {
	for _, p := range []string{"", "api/", "/api", "//evil/", "/a/../b/", "/a/./", "/a?x/", "/a#/", "/a%2f/", "/a//b/"} {
		c := DefaultTransport()
		c.BasePath = p
		if c.Validate() == nil {
			t.Errorf("accepted base path %q", p)
		}
	}
}

func TestEveryRouteIsBound(t *testing.T) {
	f := newServiceFixture(t)
	ops := f.svc.operations()
	for _, r := range console.Routes {
		if r.Authentication != console.AuthSession || r.Operation == console.OpSessionLogout {
			continue
		}
		if _, ok := ops[r.Operation]; !ok {
			t.Errorf("%s has no service binding", r.Operation)
		}
	}
}

func TestServicesJournalPrivacy(t *testing.T) {
	f := newServiceFixture(t)
	read, reveal := as(t, console.ScopeRead), as(t, console.ScopeRead, console.ScopeReveal)
	d, err := f.svc.Flow(read, console.FlowRequest{Meta: meta, Flow: "masked"})
	if err != nil {
		t.Fatal(err)
	}
	if d.Path != "" || d.Hits[0].Original != "" || d.Hits[0].Path != "" || d.Hits[0].Fingerprint == "" || d.Hits[0].Decoded == nil || *d.Hits[0].Decoded != (console.Span{Start: 5, End: 17}) {
		t.Fatalf("read view leaks or loses data: %+v", d.Hits[0])
	}
	for _, c := range d.Captures {
		if c.Text != "" {
			t.Fatal("flow detail carries body text")
		}
		if c.Kind == console.OriginalRequest && (c.Available || c.OmissionReason != "reveal_required" || c.Stage != "engine_input") {
			t.Fatalf("original without reveal: %+v", c)
		}
		if c.Kind == console.SentRequest && (c.Available || c.OmissionReason != "reveal_required") {
			t.Fatalf("sent request exposed without reveal: %+v", c)
		}
	}
	b, err := f.svc.Body(read, console.BodyRequest{FlowRequest: console.FlowRequest{Meta: meta, Flow: "masked"}, Kind: console.OriginalRequest})
	if err != nil || b.Body.Text != "" || b.Body.Available {
		t.Fatalf("original body without reveal: %+v %v", b, err)
	}
	b, err = f.svc.Body(reveal, console.BodyRequest{FlowRequest: console.FlowRequest{Meta: meta, Flow: "masked", Reveal: true}, Kind: console.OriginalRequest})
	if err != nil || !strings.Contains(b.Body.Text, "ada@lab.test") {
		t.Fatalf("revealed body: %+v %v", b, err)
	}
	if _, err := f.svc.Body(read, console.BodyRequest{FlowRequest: console.FlowRequest{Meta: meta, Flow: "masked"}, Kind: console.SentRequest, Stage: "provider_wire"}); !errors.Is(err, console.ErrNotFound) {
		t.Fatal("engine output promoted to provider wire:", err)
	}
	conv, err := f.svc.Conversation(read, console.ConversationRequest{BodyRequest: console.BodyRequest{FlowRequest: console.FlowRequest{Meta: meta, Flow: "masked"}, Kind: console.SentRequest}})
	if err != nil || conv.Available || len(conv.Items) != 0 {
		t.Fatalf("conversation %+v %v", conv, err)
	}
	if _, err := f.svc.Conversation(read, console.ConversationRequest{BodyRequest: console.BodyRequest{FlowRequest: console.FlowRequest{Meta: meta, Flow: "masked"}, Kind: console.SentRequest},
		PageQuery: console.PageQuery{Cursor: "x"}, Before: new(0)}); !errors.Is(err, console.ErrInvalid) {
		t.Fatal("cursor and before together:", err)
	}
	if _, err := f.svc.Flow(read, console.FlowRequest{Meta: meta, Flow: "missing"}); !errors.Is(err, console.ErrNotFound) {
		t.Fatal("missing flow:", err)
	}
	hits, err := f.svc.Hits(read, console.HitsRequest{RuleRequest: console.RuleRequest{Meta: meta, Rule: "email"}})
	if err != nil || len(hits.Items) != 1 || hits.Items[0].Original != "" || hits.Items[0].FlowID != "masked" {
		t.Fatalf("hits %+v %v", hits, err)
	}
	blocked, err := f.svc.Flow(read, console.FlowRequest{Meta: meta, Flow: "blocked"})
	if err != nil || blocked.RequestFindings != nil || blocked.Coverage.Complete {
		t.Fatalf("an unscanned flow reports counts: %+v %v", blocked.FlowSummary, err)
	}
}

func TestServicesCursorsAreBound(t *testing.T) {
	f := newServiceFixture(t)
	read := as(t, console.ScopeRead)
	page, err := f.svc.Flows(read, console.FlowQuery{Meta: meta, PageQuery: console.PageQuery{Limit: 1}})
	if err != nil || len(page.Items) != 1 || page.Next == "" {
		t.Fatalf("%+v %v", page, err)
	}
	if _, err := f.svc.Flows(read, console.FlowQuery{Meta: meta, PageQuery: console.PageQuery{Limit: 1, Cursor: page.Next}, Status: "masked"}); !errors.Is(err, console.ErrInvalid) {
		t.Fatal("cursor reused with another filter:", err)
	}
	next, err := f.svc.Flows(read, console.FlowQuery{Meta: meta, PageQuery: console.PageQuery{Limit: 1, Cursor: page.Next}})
	if err != nil || len(next.Items) != 1 || next.Items[0].ID == page.Items[0].ID {
		t.Fatalf("%+v %v", next, err)
	}
	if _, err := f.svc.Flows(read, console.FlowQuery{Meta: meta, PageQuery: console.PageQuery{Limit: 501}}); !errors.Is(err, console.ErrInvalid) {
		t.Fatal("limit above 500:", err)
	}
}

func TestServicesSentRequestNeedsReveal(t *testing.T) {
	f := newServiceFixture(t)
	now := time.Now()
	if err := f.store.Put(context.Background(), journal.Record{ID: "leaky", Status: "masked", Format: "openai-chat", Endpoint: "openai", Started: now, Finished: now,
		RequestFindings: new(int64(1)), SentRequest: journal.Body{Text: `{"messages":[{"role":"user","content":"x"}],"metadata":{"owner":"leo@other.test"}}`, Available: true}}); err != nil {
		t.Fatal(err)
	}
	read := as(t, console.ScopeRead)
	b, err := f.svc.Body(read, console.BodyRequest{FlowRequest: console.FlowRequest{Meta: meta, Flow: "leaky"}, Kind: console.SentRequest})
	if err != nil || b.Body.Available || b.Body.Text != "" || b.Body.OmissionReason != "reveal_required" {
		t.Fatalf("sensitive sent request without reveal: %+v %v", b, err)
	}
	b, err = f.svc.Body(read, console.BodyRequest{FlowRequest: console.FlowRequest{Meta: meta, Flow: "masked"}, Kind: console.SentRequest})
	if err != nil || b.Body.Available || b.Body.Text != "" {
		t.Fatalf("masked view exposed without reveal: %+v %v", b, err)
	}
}

func TestServicesObservedOriginalsNeedReveal(t *testing.T) {
	f := newServiceFixture(t)
	if _, err := f.ctl.SetRuleAction(context.Background(), f.ctl.Current().Version, []string{"email"}, "observe"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	sent := `{"messages":[{"role":"user","content":"card <CARD_1>, observed leo@other.test"}]}`
	for _, r := range []journal.Record{
		{ID: "observed", Status: "masked", Format: "openai-chat", Endpoint: "openai", Started: now, Finished: now, RequestFindings: new(int64(1)), ObservedFindings: new(int64(1)),
			SentRequest: journal.Body{Text: sent, Available: true}},
		{ID: "skipped", Status: "masked", Format: "openai-chat", Endpoint: "openai", Started: now, Finished: now, RequestFindings: new(int64(0)), ObserveSkipped: true,
			SentRequest: journal.Body{Text: `{"messages":[{"role":"user","content":"hello"}]}`, Available: true}},
	} {
		if err := f.store.Put(context.Background(), r); err != nil {
			t.Fatal(err)
		}
	}
	read := as(t, console.ScopeRead, console.ScopeEdit)
	for _, flow := range []string{"observed", "skipped"} {
		req := console.FlowRequest{Meta: meta, Flow: flow}
		b, err := f.svc.Body(read, console.BodyRequest{FlowRequest: req, Kind: console.SentRequest})
		if err != nil || b.Body.Available || strings.Contains(b.Body.Text, "leo@") {
			t.Fatalf("%s body without reveal: %+v %v", flow, b.Body, err)
		}
		c, err := f.svc.Conversation(read, console.ConversationRequest{BodyRequest: console.BodyRequest{FlowRequest: req, Kind: console.SentRequest}})
		if err != nil || c.Available || len(c.Items) != 0 {
			t.Fatalf("%s conversation without reveal: %+v %v", flow, c, err)
		}
		d, err := f.svc.Flow(read, req)
		if err != nil {
			t.Fatal(err)
		}
		for _, cp := range d.Captures {
			if cp.Available {
				t.Fatalf("%s capture %s offered without reveal", flow, cp.Kind)
			}
		}
	}
	b, err := f.svc.Body(as(t, console.ScopeRead, console.ScopeReveal), console.BodyRequest{FlowRequest: console.FlowRequest{Meta: meta, Flow: "observed", Reveal: true}, Kind: console.SentRequest})
	if err != nil || !strings.Contains(b.Body.Text, "leo@other.test") {
		t.Fatalf("reveal: %+v %v", b, err)
	}
}

func TestServicesSnippet(t *testing.T) {
	f := newServiceFixture(t)
	now := time.Now()
	body := `{"messages":[{"role":"user","content":"mail ada@lab.test"}]}`
	hit := journal.Hit{ID: "q1", RuleID: "email", Revision: f.revision(), Direction: "request", Type: "email_local_part", Original: "ada",
		Path: "/messages/0/content", Start: strings.Index(body, "ada"), End: strings.Index(body, "ada") + 3, DecodedStart: 5, DecodedEnd: 8, Value: "0123456789abcdef"}
	if err := f.store.Put(context.Background(), journal.Record{ID: "snip", Status: "masked", Format: "openai-chat", Endpoint: "openai", Started: now, Finished: now,
		Revision: hit.Revision, OriginalRequest: journal.Body{Text: body, Available: true}, Hits: []journal.Hit{hit}}); err != nil {
		t.Fatal(err)
	}
	s, err := f.svc.HitSnippet(as(t, console.ScopeRead, console.ScopeReveal), console.SnippetRequest{FlowRequest: console.FlowRequest{Meta: meta, Flow: "snip"}, Hit: "q1"})
	if err != nil || s.Text != "ada@lab.test" || s.Rule != "email" || s.Fingerprint == "" {
		t.Fatalf("%+v %v", s, err)
	}
}

func TestServicesKeepEngineEventData(t *testing.T) {
	f := newServiceFixture(t)
	w := journal.NewWriter(f.store, true, true)
	ms, hit := time.Millisecond, true
	ev := engine.Event{
		Correlation: engine.Correlation{ExchangeID: "ev1", HostRequestID: "req-7", AttemptID: "try-2"}, Revision: "r", RequestAction: engine.ForwardProtected, At: time.Now(),
		Coverage:        engine.Coverage{Complete: false, Reason: "budget", FieldsVisited: 3, FieldsSkipped: 1, Work: engine.WorkCounters{ScanBytes: 99}},
		Timing:          engine.Timing{Processing: &ms, Mask: &ms, Observe: &ms, Cache: &ms, CacheHit: &hit},
		RequestFindings: 1, ShadowedTruncated: true, ConfirmedThrough: 12, ConfirmationKnown: true,
		Findings: []engine.Finding{{ID: "q1", Direction: "response", RuleID: "email", SourceRevision: "older", Source: &engine.Span{Start: 1, End: 4}}},
		Capture: &engine.Capture{
			OriginalRequest:  engine.CapturedBody{Body: []byte("{}"), Available: true, TotalBytes: 2, TotalBytesKnown: true},
			ProtectedRequest: engine.CapturedBody{TotalBytes: 7, TotalBytesKnown: true},
			ClientResponse:   engine.CapturedBody{Body: []byte("x"), Available: true, Truncated: true, TotalBytes: 300000, TotalBytesKnown: true},
		},
	}
	if err := journal.NewSink(w).Emit(journal.WithExchange(context.Background(), &journal.Exchange{Status: "masked", Format: "openai-chat"}), ev); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	d, err := f.svc.Flow(as(t, console.ScopeRead, console.ScopeReveal), console.FlowRequest{Meta: meta, Flow: "ev1", Reveal: true})
	if err != nil {
		t.Fatal(err)
	}
	if d.Coverage.Complete || d.Coverage.Reason != "budget" || d.Coverage.FieldsVisited != 3 || d.Coverage.Work.ScanBytes != 99 {
		t.Fatalf("coverage %+v", d.Coverage)
	}
	if d.RequestID != "req-7" || d.AttemptID != "try-2" || d.Timing.MaskNS == nil || *d.Timing.CacheNS != ms.Nanoseconds() || d.Timing.CacheHit == nil || !*d.Timing.CacheHit {
		t.Fatalf("correlation/timing %+v", d.FlowSummary)
	}
	if !d.ShadowedTruncated || d.Hits[0].SourceRevision != "older" {
		t.Fatalf("flags %+v", d)
	}
	totals := map[console.BodyKind]*int64{}
	for _, c := range d.Captures {
		totals[c.Kind] = c.TotalBytes
		if c.Kind == console.ClientResponse && (c.ConfirmedThrough == nil || *c.ConfirmedThrough != 12) {
			t.Fatalf("confirmation %+v", c)
		}
	}
	if *totals[console.OriginalRequest] != 2 || *totals[console.SentRequest] != 7 || *totals[console.ClientResponse] != 300000 || totals[console.ReceivedResponse] != nil {
		t.Fatalf("totals %v", totals)
	}
	// Incomplete coverage keeps the sent request behind reveal.
	b, err := f.svc.Body(as(t, console.ScopeRead), console.BodyRequest{FlowRequest: console.FlowRequest{Meta: meta, Flow: "ev1"}, Kind: console.SentRequest})
	if err != nil || b.Body.Available {
		t.Fatalf("%+v %v", b, err)
	}
	// A record from before the engine's coverage is unknown, not complete.
	legacy, err := f.svc.Flow(as(t, console.ScopeRead), console.FlowRequest{Meta: meta, Flow: "masked"})
	if err != nil || legacy.Coverage.Complete || legacy.Coverage.Reason != "coverage_unknown" {
		t.Fatalf("legacy coverage %+v %v", legacy.Coverage, err)
	}
}

func TestManifestQueryDecodesForEveryOperation(t *testing.T) {
	f := newServiceFixture(t)
	for op, o := range f.svc.operations() {
		query := map[string][]string{}
		for _, q := range o.route.Query {
			query[q] = []string{"1"}
		}
		var body json.RawMessage
		if o.route.Method != http.MethodGet {
			body = json.RawMessage(`{}`)
		}
		_, err := o.call(context.Background(), func(into any) error { return decodeOperation(o.route, query, body, into) })
		var se *console.ServiceError
		if errors.As(err, &se) && se.Field != "" && slices.Contains(o.route.Query, se.Field) {
			t.Errorf("%s: query %s: %v", op, se.Field, err)
		}
	}
}
