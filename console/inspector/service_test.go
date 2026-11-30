package inspector

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/andreeyka/llm-guard/console/evaluation/evaluationtest"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
)

const instance = "proxy-test"

type serviceFixture struct {
	t       *testing.T
	svc     *Services
	store   *journal.Store
	manager *rulesmgr.Manager
}

func newServiceFixture(t *testing.T) *serviceFixture {
	t.Helper()
	store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	manager, err := rulesmgr.New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	rev := manager.Snapshot().Revision
	now := time.Now()
	for _, r := range []journal.Record{
		{ID: "masked", Status: "masked", Endpoint: "openai", Format: "openai-chat", Method: "POST", Path: "/v1/chat/completions", Revision: rev, Mode: "mask",
			Started: now, Finished: now, RequestFindings: new(int64(1)),
			OriginalRequest: journal.Body{Text: `{"messages":[{"role":"user","content":"mail ada@lab.test"}]}`, Available: true},
			SentRequest:     journal.Body{Text: `{"messages":[{"role":"user","content":"mail <EMAIL_1>"}]}`, Available: true},
			Hits:            []journal.Hit{{ID: "h1", RuleID: "email", Revision: rev, Direction: "request", Type: "email", Original: "ada@lab.test", Replacement: "<EMAIL_1>", Path: "/messages/0/content", Start: 40, End: 52, OutputStart: 40, OutputEnd: 49, DecodedStart: 5, DecodedEnd: 17, Value: "0123456789abcdef"}},
			RuleYAML:        map[string]string{"email": manager.Snapshot().RuleYAML["email"]}},
		{ID: "blocked", Status: "blocked", Endpoint: "openai", Format: "openai-chat", Started: now.Add(-time.Second), Finished: now.Add(-time.Second), Reason: "budget"},
	} {
		if err := store.Put(context.Background(), r); err != nil {
			t.Fatal(err)
		}
	}
	status := func() Status {
		return Status{StoreOriginals: true, StoreBodies: true, BodyLimitBytes: journal.BodyLimit, RetentionSeconds: 3600}
	}
	svc := NewServices(instance, "proxy", WithCatalog(store, manager), status, WithRuleControl(manager), WithRuleStatus(manager.Status),
		WithAnalytics(store, true, true), WithRuleCosts(manager.Costs), WithPackPreview(manager.PreviewPack), WithEvaluation(evaluationtest.Service(t)))
	return &serviceFixture{t: t, svc: svc, store: store, manager: manager}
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
	if err != nil || h.HostKind != "proxy" || !h.Capture.StoreOriginals || h.Revision == "" || h.Meta != meta {
		t.Fatalf("%+v %v", h, err)
	}
	caps, err := f.svc.Capabilities(read, console.Request{Meta: meta})
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range caps.Operations {
		if op == console.OpRulesSave || op == console.OpRulesBacktest {
			t.Fatalf("read principal offered %s", op)
		}
	}
	if !caps.Replay {
		t.Fatal("replay not offered with an evaluation engine and originals")
	}
	bare := NewServices(instance, "proxy", WithCatalog(f.store, f.manager), nil, WithRuleControl(f.manager))
	if caps, err := bare.Capabilities(read, console.Request{Meta: meta}); err != nil || caps.Replay {
		t.Fatal("replay offered without an evaluation engine", err)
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
		if c.Kind == console.SentRequest && !c.Available {
			t.Fatalf("masked sent request hidden: %+v", c)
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
	if err != nil || conv.Total != 1 || conv.Items[0].Text != "mail <EMAIL_1>" {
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

func TestServicesMutationsAreCompareAndSet(t *testing.T) {
	f := newServiceFixture(t)
	edit := as(t, console.ScopeRead, console.ScopeEdit)
	rev := f.manager.Snapshot().Revision
	change := func(expected string, ttl int64) error {
		_, err := f.svc.SetActions(edit, console.ActionsRequest{Mutation: console.Mutation{Meta: meta, ExpectedRevision: expected, Note: console.ChangeNote{Reason: "test"}},
			Rules: []string{"email"}, Action: console.ActionObserve, TTLSeconds: ttl})
		return err
	}
	if err := change("", 0); !errors.Is(err, console.ErrInvalid) {
		t.Fatal("missing expected revision:", err)
	}
	if err := change("stale", 0); !errors.Is(err, console.ErrConflict) {
		t.Fatal("stale revision:", err)
	}
	for _, ttl := range []int64{-1, 59, console.MaxActionTTLSeconds + 1} {
		if err := change(rev, ttl); !errors.Is(err, console.ErrInvalid) {
			t.Fatalf("ttl %d: %v", ttl, err)
		}
	}
	if f.manager.Snapshot().Revision != rev {
		t.Fatal("refused change was applied")
	}
	res, err := f.svc.SetActions(edit, console.ActionsRequest{Mutation: console.Mutation{Meta: meta, ExpectedRevision: rev}, Rules: []string{"email"}, Action: console.ActionObserve, TTLSeconds: 600})
	if err != nil || res.Revision == rev || res.AuditID == "" {
		t.Fatalf("%+v %v", res, err)
	}
	if _, err := f.svc.SetActions(as(t, console.ScopeRead), console.ActionsRequest{Mutation: console.Mutation{Meta: meta, ExpectedRevision: res.Revision}, Rules: []string{"email"}, Action: console.ActionEnforce}); !errors.Is(err, console.ErrForbidden) {
		t.Fatal("read principal changed a rule:", err)
	}
	src, err := f.svc.Source(as(t, console.ScopeRead, console.ScopeEdit, console.ScopeReveal), console.RuleRequest{Meta: meta, Rule: "email"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Save(edit, console.SaveRuleRequest{Mutation: console.Mutation{Meta: meta, ExpectedRevision: res.Revision}, Rule: "email", Source: src.YAML}); !errors.Is(err, console.ErrInvalid) {
		t.Fatal("save without expected version:", err)
	}
	if _, err := f.svc.Delete(edit, console.DeleteRuleRequest{Mutation: console.Mutation{Meta: meta, ExpectedRevision: res.Revision}, Rule: "email", ExpectedVersion: "old"}); !errors.Is(err, console.ErrConflict) {
		t.Fatal("delete at a stale version:", err)
	}
	if _, err := f.svc.Reload(edit, console.Mutation{Meta: meta, ExpectedRevision: rev}); !errors.Is(err, console.ErrConflict) {
		t.Fatal("reload at a stale revision:", err)
	}
}

func TestServicesReadViewOfSourcesHidesExamples(t *testing.T) {
	f := newServiceFixture(t)
	edit := as(t, console.ScopeRead, console.ScopeEdit, console.ScopeReveal)
	rule := `{"id":"inventory","category":"PII","action":"enforce","pattern":"INV-[0-9]{4,}","examples":{"match":["INV-4242"]},` +
		`"layout":{"value":"$match","parts":[{"hide":{"capture":"$value","type":"asset_id"}}]}}`
	if _, err := f.svc.Save(edit, console.SaveRuleRequest{Mutation: console.Mutation{Meta: meta, ExpectedRevision: f.manager.Snapshot().Revision}, Rule: "inventory", Source: rule, Create: true}); err != nil {
		t.Fatal(err)
	}
	full, err := f.svc.Source(edit, console.RuleRequest{Meta: meta, Rule: "inventory"})
	if err != nil || !strings.Contains(full.YAML, "INV-4242") || !full.Editable {
		t.Fatalf("%+v %v", full, err)
	}
	view, err := f.svc.Source(as(t, console.ScopeRead, console.ScopeEdit), console.RuleRequest{Meta: meta, Rule: "inventory"})
	if err != nil || strings.Contains(view.YAML, "INV-4242") || strings.Contains(string(view.Model), "INV-4242") || view.Editable || !strings.Contains(view.YAML, "INV-[0-9]") {
		t.Fatalf("read view %+v %v", view, err)
	}
	_, err = f.svc.Save(as(t, console.ScopeRead, console.ScopeEdit), console.SaveRuleRequest{Mutation: console.Mutation{Meta: meta, ExpectedRevision: f.manager.Snapshot().Revision},
		Rule: "inventory", Source: view.YAML, ExpectedVersion: full.Version})
	if !errors.Is(err, console.ErrForbidden) {
		t.Fatal("a read view overwrote hidden examples:", err)
	}
}

func findingRules(e console.Evaluation) []string {
	var out []string
	for _, f := range e.Findings {
		if !f.Observed {
			out = append(out, f.Rule)
		}
	}
	return out
}

// Draft, Validate and Examples run on the real engine: the three draft
// evaluations, shadowed/lost findings and explicit field samples.
func TestServicesEvaluateOnEngine(t *testing.T) {
	f := newServiceFixture(t)
	edit := as(t, console.ScopeRead, console.ScopeEdit)
	v, err := f.svc.Validate(edit, console.DraftRequest{Meta: meta, Source: inventoryRule})
	if err != nil || !v.Valid || v.ExpandedPattern == "" {
		t.Fatalf("validation: %+v %v", v, err)
	}
	v, err = f.svc.Validate(edit, console.DraftRequest{Meta: meta, Source: `{"id":"x"}`})
	if err != nil || v.Valid || len(v.Problems) == 0 {
		t.Fatalf("invalid rule: %+v %v", v, err)
	}
	const sample = "ticket INV-12345 for ada@lab.example.org"
	d, err := f.svc.Draft(edit, console.DraftRequest{Meta: meta, Source: inventoryRule, Sample: sample})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(findingRules(d.Candidate), "inventory") || !slices.Contains(findingRules(d.Alone), "inventory") || slices.Contains(findingRules(d.Current), "inventory") {
		t.Fatalf("draft evaluations: candidate %v alone %v current %v", d.Candidate.Findings, d.Alone.Findings, d.Current.Findings)
	}
	if slices.Contains(findingRules(d.Alone), "email") || !slices.Contains(findingRules(d.Candidate), "email") {
		t.Fatal("alone policy must hold only the draft", d.Alone.Findings)
	}
	for _, fd := range d.Candidate.Findings {
		if fd.Rule == "inventory" && sample[fd.Span.Start:fd.Span.End] != "INV-12345" {
			t.Fatalf("span %+v", fd.Span)
		}
	}
	// Contextual samples apply the rule's endpoint scope literally.
	scoped := strings.Replace(inventoryRule, `"layout":`, `"scope":{"endpoints":["team"]},"layout":`, 1)
	for endpoint, want := range map[string]bool{"team": true, "other": false} {
		d, err := f.svc.Draft(edit, console.DraftRequest{Meta: meta, Source: scoped, Sample: "INV-12345", Endpoint: endpoint, Path: "/messages/0/content"})
		if err != nil || slices.Contains(findingRules(d.Candidate), "inventory") != want {
			t.Fatalf("endpoint %s: %+v %v", endpoint, d.Candidate, err)
		}
	}
	ex, err := f.svc.Examples(edit, console.ExamplesRequest{DraftRequest: console.DraftRequest{Meta: meta, Source: inventoryRule},
		Examples: []console.Example{{Text: "INV-12345", Expected: true}, {Text: "INV-12", Expected: false}, {Text: "nothing", Expected: true}}})
	if err != nil || len(ex.Results) != 3 || !ex.Results[0].Passed || !ex.Results[1].Passed || ex.Results[2].Passed {
		t.Fatalf("examples %+v %v", ex, err)
	}
	if _, err := f.svc.Draft(edit, console.DraftRequest{Meta: meta, Source: inventoryRule, Sample: "x", Document: &console.EvaluationDocument{Format: "openai-chat", Operation: "generate"}}); !errors.Is(err, console.ErrInvalid) {
		t.Fatal("document and sample together:", err)
	}
	// A host without an evaluation engine answers not implemented, never an empty result.
	bare := NewServices(instance, "proxy", WithCatalog(f.store, f.manager), nil, WithRuleControl(f.manager))
	_, err = bare.Draft(edit, console.DraftRequest{Meta: meta, Source: inventoryRule, Sample: "INV-12345"})
	if p, status := console.ProblemFor(err); status != http.StatusNotImplemented || p.Code != console.CodeNotImplemented {
		t.Fatalf("draft without engine: %d %+v", status, p)
	}
}

// Backtest replays saved originals; a record the engine walker refuses (an
// unknown content part type, accepted by older versions) is skipped with the
// engine's reason instead of failing the whole run or counting as clean.
func TestServicesBacktestSkipsUnknownParts(t *testing.T) {
	f := newServiceFixture(t)
	now := time.Now()
	old := `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"INV-77777"},{"type":"future_part","text":"INV-88888"}]}]}`
	if err := f.store.Put(context.Background(), journal.Record{ID: "legacy", Status: "masked", Format: "openai-chat", Endpoint: "openai", Started: now, Finished: now,
		OriginalRequest: journal.Body{Text: old, Available: true}}); err != nil {
		t.Fatal(err)
	}
	all := as(t, console.ScopeRead, console.ScopeEdit, console.ScopeReveal)
	res, err := f.svc.Backtest(all, console.BacktestRequest{DraftRequest: console.DraftRequest{Meta: meta, Source: inventoryRule}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Available || res.Flows != 1 || res.SkipReasons["unsupported_input"] != 1 || res.SkipReasons["original_unavailable"] != 1 || res.Skipped != 2 {
		t.Fatalf("backtest %+v", res)
	}
	for _, e := range res.Added {
		if strings.Contains(e.Text, "INV-88888") || strings.Contains(e.Text, "INV-77777") {
			t.Fatal("a refused record produced findings", e)
		}
	}
	if _, err := f.svc.Backtest(as(t, console.ScopeRead, console.ScopeEdit), console.BacktestRequest{DraftRequest: console.DraftRequest{Meta: meta, Source: inventoryRule}}); !errors.Is(err, console.ErrForbidden) {
		t.Fatal("backtest without reveal:", err)
	}
}

// A sent request is shown without reveal only when the engine's privateCopy
// finds nothing sensitive in all its members, whatever the recorded status.
func TestServicesSentRequestNeedsPrivateCopy(t *testing.T) {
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
	if err != nil || !strings.Contains(b.Body.Text, "<EMAIL_1>") {
		t.Fatalf("clean masked view hidden: %+v %v", b, err)
	}
}

// A snippet through the service layer uses EvaluateExamples.Hit: the hit is
// one hidden component (the local part), the snippet the whole match.
func TestServicesSnippet(t *testing.T) {
	f := newServiceFixture(t)
	now := time.Now()
	body := `{"messages":[{"role":"user","content":"mail ada@lab.test"}]}`
	hit := journal.Hit{ID: "q1", RuleID: "email", Revision: f.manager.Snapshot().Revision, Direction: "request", Type: "email_local_part", Original: "ada",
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

func TestContractTransport(t *testing.T) {
	f := newServiceFixture(t)
	id := console.LocalIdentity{Credential: hexKey(consoleKey), Subject: "admin", InstanceID: instance, Grants: []console.Scope{console.ScopeRead}}
	h, err := f.svc.ContractHandler("/console/v1/", BearerL(id))
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, target, body string, bearer bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		if bearer {
			r.Header.Set("Authorization", "Bearer "+consoleKey)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	q := url.Values{"schema": {"1"}, "instance_id": {instance}, "flow": {"masked"}}
	if w := do("GET", "/console/v1/flow?"+q.Encode(), "", false); w.Code != 401 || w.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("anonymous: %d", w.Code)
	}
	w := do("GET", "/console/v1/flow?"+q.Encode(), "", true)
	var d console.FlowDetail
	if err := json.Unmarshal(w.Body.Bytes(), &d); w.Code != 200 || err != nil || d.ID != "masked" || d.Meta != meta {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	q.Set("reveal", "true")
	w = do("GET", "/console/v1/flow?"+q.Encode(), "", true)
	var problem console.ErrorResponse
	if err := json.Unmarshal(w.Body.Bytes(), &problem); w.Code != 403 || err != nil || problem.Error.Code != console.CodeForbidden || problem.Meta != meta {
		t.Fatalf("reveal without scope: %d %s", w.Code, w.Body)
	}
	q.Del("reveal")
	q.Set("debug", "1")
	if w := do("GET", "/console/v1/flow?"+q.Encode(), "", true); w.Code != 400 {
		t.Fatalf("unknown query parameter: %d", w.Code)
	}
	q.Del("debug")
	q.Set("schema", "2")
	if w := do("GET", "/console/v1/flow?"+q.Encode(), "", true); w.Code != 400 || !strings.Contains(w.Body.String(), console.CodeUnsupportedSchema) {
		t.Fatalf("unknown schema: %d %s", w.Code, w.Body)
	}
	// A write route is mounted, but a read principal is refused on it.
	body := `{"schema":1,"instance_id":"` + instance + `","expected_revision":"r","note":{"reason":""},"rules":["email"],"action":"observe","ttl_seconds":0}`
	if w := do("PUT", "/console/v1/rule-actions", body, true); w.Code != 403 {
		t.Fatalf("write as reader: %d %s", w.Code, w.Body)
	}
	if w := do("GET", "/api/v1/status", "", true); w.Code != 404 {
		t.Fatal("contract mounted outside its base path")
	}
	// The same operation in-process.
	res, err := f.svc.Call(as(t, console.ScopeRead), console.OperationRequest{Operation: console.OpJournalFlows, Query: map[string][]string{"schema": {"1"}, "instance_id": {instance}, "limit": {"1"}}})
	var page console.Page[console.FlowSummary]
	if err != nil || res.Problem != nil || json.Unmarshal(res.Body, &page) != nil || len(page.Items) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	res, _ = f.svc.Call(as(t, console.ScopeRead), console.OperationRequest{Operation: console.OpJournalFlows, Query: map[string][]string{"schema": {"1"}, "instance_id": {instance}, "limit": {"1", "2"}}})
	if res.Problem == nil || res.Problem.Code != console.CodeInvalid {
		t.Fatalf("repeated scalar accepted: %+v", res)
	}
}
