package inspector

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/andreeyka/llm-guard/console/evaluation"
	"github.com/andreeyka/llm-guard/console/evaluation/evaluationtest"
	"github.com/andreeyka/llm-guard/console/rulehistory"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/engine/rules"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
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
		WithAnalytics(store, true, true), WithRuleCosts(func() rulesmgr.Costs { return rulesmgr.CostsOf(engine.RuleCosts{SampleRate: 32}, time.Time{}) }), WithPackPreview(manager.PreviewPack), WithEvaluation(evaluationtest.Service(t)))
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
	ex, err := f.svc.Examples(as(t, console.ScopeRead, console.ScopeEdit, console.ScopeReveal), console.ExamplesRequest{DraftRequest: console.DraftRequest{Meta: meta, Source: inventoryRule},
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

// Every persisted body requires reveal, including previously masked output.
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

// Observe rules leave their values in the forwarded request: a read view of a
// "masked" request with an observed original, or with observe skipped, must not
// show it without reveal (review B2), neither as body nor as conversation.
func TestServicesObservedOriginalsNeedReveal(t *testing.T) {
	f := newServiceFixture(t)
	if err := f.manager.SetActionsFor([]rules.RuleID{"email"}, rules.Observe, 0, rulesmgr.Audit{}); err != nil {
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

// Every query parameter the manifest declares decodes into its operation's
// request, for mutations too (review I2): a former path identifier is never
// an "unknown query parameter".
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

func TestPathAdaptersAndStrictBodies(t *testing.T) {
	f := newServiceFixture(t)
	edit := as(t, console.ScopeRead, console.ScopeEdit)
	rev := f.manager.Snapshot().Revision
	call := func(op console.Operation, rule, body string) console.OperationResponse {
		t.Helper()
		res, err := f.svc.Call(edit, console.OperationRequest{Operation: op, Query: map[string][]string{"rule": {rule}}, Body: json.RawMessage(body)})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	mut := `"schema":1,"instance_id":"` + instance + `","expected_revision":"` + rev + `","note":{"reason":"r"}`
	// A single-rule action from the path is a list of one.
	if res := call(console.OpRulesAction, "email", `{`+mut+`,"action":"observe","ttl_seconds":0}`); res.Problem != nil {
		t.Fatalf("rule-action?rule=email: %+v", res.Problem)
	}
	if a, _ := f.manager.Snapshot().Rule("email"); a.Action != rules.Observe {
		t.Fatal("single action not applied", a.Action)
	}
	rev = f.manager.Snapshot().Revision
	mut = `"schema":1,"instance_id":"` + instance + `","expected_revision":"` + rev + `","note":{"reason":"r"}`
	if res := call(console.OpRulesAction, "email", `{`+mut+`,"rules":["phone"],"action":"enforce","ttl_seconds":0}`); res.Problem == nil || res.Problem.Code != console.CodeInvalid {
		t.Fatalf("conflicting rule accepted: %+v", res)
	}
	// Trailing bytes after the document are refused before anything runs.
	if res := call(console.OpRulesAction, "email", `{`+mut+`,"action":"enforce","ttl_seconds":0}}`); res.Problem == nil || res.Problem.Code != console.CodeInvalid {
		t.Fatalf("trailing garbage accepted: %+v", res)
	}
	if a, _ := f.manager.Snapshot().Rule("email"); a.Action != rules.Observe {
		t.Fatal("a refused request changed the rule")
	}
	verdict := `{` + mut + `,"verdict":{"fingerprint":"0123456789abcdef","verdict":"confirmed","flow_id":"masked","hit_id":"h1"}}`
	if res := call(console.OpVerdictsSet, "email", verdict); res.Problem != nil {
		t.Fatalf("rule-verdicts?rule=email: %+v", res.Problem)
	}
	conflict := strings.Replace(verdict, `"verdict":{`, `"verdict":{"rule":"phone",`, 1)
	if res := call(console.OpVerdictsSet, "email", conflict); res.Problem == nil || res.Problem.Code != console.CodeInvalid {
		t.Fatalf("verdict rule conflict accepted: %+v", res)
	}
}

// historyFixture records catalog changes the way the proxy does.
func historyFixture(t *testing.T, f *serviceFixture) *rulehistory.Store {
	t.Helper()
	historyDir := t.TempDir()
	if err := os.Chmod(historyDir, 0700); err != nil {
		t.Fatal(err)
	}
	h, err := rulehistory.Open(filepath.Join(historyDir, "rules-history.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	record := func(c rulesmgr.Change) {
		state := map[string]string{}
		for id, y := range c.Next.RuleYAML {
			state[string(id)] = y
		}
		if _, err := h.Record(context.Background(), time.Now(), string(c.Trigger), state, rulehistory.Attribution{Actor: c.Actor, Principal: c.Principal,
			AuditID: c.ID, Operation: c.Operation, Reason: c.Reason, ExceptionsYAML: c.Next.ExceptionsYAML}); err != nil {
			t.Error(err)
		}
	}
	// The first record is the baseline; changes after it become events.
	record(rulesmgr.Change{Trigger: rulesmgr.TriggerStartup, Next: f.manager.Snapshot()})
	f.manager.OnChange(record)
	f.svc.h.history = h
	return h
}

// The audit trail names the verified principal; a caller label, even one
// spelled like a principal, never becomes the subject (review I4). The audit
// ID of a mutation is the stored record's ID and is found by operation (I5).
func TestServicesAuditIdentity(t *testing.T) {
	f := newServiceFixture(t)
	historyFixture(t, f)
	// A legacy client sends a forged actor header through the L console.
	legacy := legacyHandler(WithCatalog(f.store, f.manager), nil, WithRuleControl(f.manager))
	h := RequireKey(legacy, hexKey(consoleKey), time.Now)
	r := httptest.NewRequest("PUT", "/api/v1/rules/email/action", strings.NewReader(`{"action":"observe","reason":"legacy"}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+consoleKey)
	r.Header.Set("X-LLM-Guard-Actor", "L:forged-admin")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	edit := as(t, console.ScopeRead, console.ScopeEdit)
	res, err := f.svc.SetActions(edit, console.ActionsRequest{Mutation: console.Mutation{Meta: meta, ExpectedRevision: f.manager.Snapshot().Revision,
		Note: console.ChangeNote{Reason: "service", Label: "L:also-forged"}}, Rules: []string{"email"}, Action: console.ActionEnforce})
	if err != nil {
		t.Fatal(err)
	}
	if res.Revision != f.manager.Snapshot().Revision {
		t.Fatal("result revision is not the applied one")
	}
	page, err := f.svc.Audit(edit, console.AuditRequest{Meta: meta})
	if err != nil || len(page.Items) < 2 {
		t.Fatalf("%+v %v", page, err)
	}
	var viaKey, viaService *console.Audit
	for i := range page.Items {
		a := &page.Items[i]
		if a.Subject == "forged-admin" || a.Subject == "also-forged" {
			t.Fatalf("a label became the subject: %+v", a)
		}
		switch a.Note.Reason {
		case "legacy":
			viaKey = a
		case "service":
			viaService = a
		}
	}
	if viaKey == nil || viaKey.Subject != KeySubject || viaKey.Provider != console.ModelL || viaKey.Note.Label != "L:forged-admin" {
		t.Fatalf("legacy change: %+v", viaKey)
	}
	if viaService == nil || viaService.Subject != "tester" || viaService.ID != res.AuditID || viaService.Operation != console.OpRulesActions || viaService.Note.Label != "L:also-forged" {
		t.Fatalf("service change: %+v (result %+v)", viaService, res)
	}
	byOp, err := f.svc.Audit(edit, console.AuditRequest{Meta: meta, Operation: console.OpRulesActions, Subject: "tester"})
	if err != nil || len(byOp.Items) == 0 {
		t.Fatalf("%+v %v", byOp, err)
	}
	for _, a := range byOp.Items {
		if a.Operation != console.OpRulesActions || a.Subject != "tester" {
			t.Fatalf("filter leaked %+v", a)
		}
	}
	if forged, _ := f.svc.Audit(edit, console.AuditRequest{Meta: meta, Subject: "forged-admin"}); len(forged.Items) != 0 {
		t.Fatal("subject filter matched a label")
	}
}

// Engine data survives the journal: Event -> Sink -> store -> Services keeps
// incomplete coverage incomplete, and carries correlation, timing phases,
// stage totals, source revisions and truncation flags (review I6).
func TestServicesKeepEngineEventData(t *testing.T) {
	f := newServiceFixture(t)
	w := journal.NewWriter(f.store, true, true)
	ms, hit := time.Millisecond, true
	ev := engine.Event{
		Correlation: engine.Correlation{ExchangeID: "ev1", HostRequestID: "req-7", AttemptID: "try-2"}, Revision: "r", Mode: engine.MaskMode, At: time.Now(),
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

// The contract pack preview carries what the legacy one shows: changed
// fields, exception changes and the journal replay (review I7).
func TestServicesPackPreviewParity(t *testing.T) {
	f := newServiceFixture(t)
	before := f.manager.Snapshot()
	if err := f.manager.SetActionsFor([]rules.RuleID{"email"}, rules.Observe, 0, rulesmgr.Audit{}); err != nil {
		t.Fatal(err)
	}
	after := f.manager.Snapshot()
	svc := NewServices(instance, "proxy", WithCatalog(f.store, f.manager), nil, WithSnapshots(f.manager.Snapshot), WithEvaluation(evaluationtest.Service(t)),
		WithAnalytics(f.store, true, true), WithPackPreview(func(string, bool) (*rulesmgr.Snapshot, *rulesmgr.Snapshot, string, error) {
			return before, after, "digest", nil
		}))
	public, err := svc.PackPreview(as(t, console.ScopeRead), console.PackPreviewRequest{Meta: meta, Source: "pack", Flows: 10})
	if err != nil || public.Replay.Available || public.Replay.Flows != 0 {
		t.Fatalf("replay without reveal: %+v %v", public, err)
	}
	p, err := svc.PackPreview(as(t, console.ScopeRead, console.ScopeReveal), console.PackPreviewRequest{Meta: meta, Source: "pack", Flows: 10})
	if err != nil {
		t.Fatal(err)
	}
	if p.Digest != "digest" || p.Revision != after.Revision || len(p.Changes) != 1 || p.Changes[0].Rule != "email" || !slices.Contains(p.Changes[0].Fields, "action") ||
		p.Changes[0].Before != "enforce" || p.Changes[0].After != "observe" || p.Changes[0].JournalHits != 1 {
		t.Fatalf("changes %+v", p)
	}
	if !p.Replay.Available || p.Replay.Flows != 1 || len(p.Replay.Rules) != 1 || p.Replay.Rules[0].Before == 0 || p.Replay.Rules[0].After != 0 || p.Replay.Rules[0].ObservedAfter != p.Replay.Rules[0].Before {
		t.Fatalf("replay %+v", p.Replay)
	}
	if _, err := svc.PackPreview(as(t, console.ScopeRead), console.PackPreviewRequest{Meta: meta, Source: "pack", Flows: 501}); !errors.Is(err, console.ErrInvalid) {
		t.Fatal(err)
	}
}

// fakeEvaluator answers every evaluation with a fixed result.
type fakeEvaluator struct {
	result func(context.Context) engine.EvaluationResult
}

func (f fakeEvaluator) Evaluate(ctx context.Context, _ *engine.Policy, _ engine.EvaluationRequest) engine.EvaluationResult {
	return f.result(ctx)
}

// A refused, failed or timed-out editor evaluation is an error, never a valid
// rule, even when the catalog compile accepts the draft (review I8).
func TestServicesValidateNeverHidesEngineRefusal(t *testing.T) {
	f := newServiceFixture(t)
	for name, result := range map[string]func(context.Context) engine.EvaluationResult{
		"fault": func(context.Context) engine.EvaluationResult {
			return engine.EvaluationResult{Fault: &engine.Fault{Code: "invalid_input"}}
		},
		"budget": func(context.Context) engine.EvaluationResult {
			return engine.EvaluationResult{Fault: &engine.Fault{Code: "budget_exceeded"}}
		},
		"not-accept": func(context.Context) engine.EvaluationResult {
			return engine.EvaluationResult{Kind: engine.EvaluateEditor, Editor: &engine.EditorResult{Valid: true}}
		},
		"deadline": func(ctx context.Context) engine.EvaluationResult {
			<-ctx.Done()
			return engine.EvaluationResult{Fault: &engine.Fault{Code: "canceled"}}
		},
	} {
		svc := NewServices(instance, "proxy", WithCatalog(f.store, f.manager), nil, WithRuleControl(f.manager),
			WithEvaluation(evaluation.New(fakeEvaluator{result}, engine.Compile)))
		v, err := svc.Validate(as(t, console.ScopeRead, console.ScopeEdit), console.DraftRequest{Meta: meta, Source: inventoryRule, Limits: console.EvaluationLimits{TimeoutMS: 50}})
		if err == nil || v.Valid {
			t.Errorf("%s: validation %+v err=%v", name, v, err)
		}
	}
}

// Evaluation limits from the request lower the server's ceilings and are
// applied, not only validated; replays are bounded in number (review I10).
func TestServicesApplyEvaluationLimits(t *testing.T) {
	f := newServiceFixture(t)
	edit := as(t, console.ScopeRead, console.ScopeEdit)
	if _, err := f.svc.Draft(edit, console.DraftRequest{Meta: meta, Source: inventoryRule, Sample: "INV-12345 INV-67890", Limits: console.EvaluationLimits{MaxBytes: 8}}); !errors.Is(err, console.ErrInvalid) {
		t.Fatal("sample above max_bytes:", err)
	}
	d, err := f.svc.Draft(edit, console.DraftRequest{Meta: meta, Source: inventoryRule, Sample: "INV-12345 INV-67890 INV-11111", Limits: console.EvaluationLimits{MaxFindings: 1}})
	if err != nil || len(d.Candidate.Findings) != 1 || d.Candidate.Complete || d.Candidate.Reason != "max_findings" {
		t.Fatalf("max_findings: %+v %v", d.Candidate, err)
	}
	if _, err := f.svc.Validate(edit, console.DraftRequest{Meta: meta, Source: inventoryRule, Limits: console.EvaluationLimits{TimeoutMS: -1}}); !errors.Is(err, console.ErrInvalid) {
		t.Fatal("negative limit:", err)
	}
	// All replay slots taken: a backtest waits until its deadline, then fails retryably.
	for range cap(f.svc.h.replaySlots) {
		f.svc.h.replaySlots <- struct{}{}
	}
	_, err = f.svc.Backtest(as(t, console.ScopeRead, console.ScopeEdit, console.ScopeReveal), console.BacktestRequest{DraftRequest: console.DraftRequest{Meta: meta, Source: inventoryRule,
		Limits: console.EvaluationLimits{TimeoutMS: 100}}})
	if p, _ := console.ProblemFor(err); !errors.Is(err, console.ErrUnavailable) || !p.Retryable {
		t.Fatalf("busy replay: %v", err)
	}
}

// snippetFor stores one request hit and asks the service for its snippet.
func snippetFor(t *testing.T, f *serviceFixture, content, rule, typ, original string, at int) (console.Snippet, error) {
	t.Helper()
	raw, _ := json.Marshal(content)
	body := `{"messages":[{"role":"user","content":` + string(raw) + `}]}`
	rev := f.manager.Snapshot().Revision
	hit := journal.Hit{ID: "c1", RuleID: rule, Revision: rev, Direction: "request", Type: typ, Original: original, Path: "/messages/0/content",
		DecodedStart: at, DecodedEnd: at + len(original), Value: "0123456789abcdef"}
	now := time.Now()
	if err := f.store.Put(context.Background(), journal.Record{ID: "compound", Status: "masked", Format: "openai-chat", Endpoint: "openai", Started: now, Finished: now,
		Revision: rev, OriginalRequest: journal.Body{Text: body, Available: true}, Hits: []journal.Hit{hit}}); err != nil {
		t.Fatal(err)
	}
	return f.svc.HitSnippet(as(t, console.ScopeRead, console.ScopeReveal), console.SnippetRequest{FlowRequest: console.FlowRequest{Meta: meta, Flow: "compound"}, Hit: "c1"})
}

// Former TestCompoundSnippet* (review I9), now on EvaluateExamples.Hit: a
// rule that needs a keyword gets it as context, and an adjacent secret of
// another value is never part of the example.
func TestSnippetCompoundContextOnEngine(t *testing.T) {
	f := newServiceFixture(t)
	src, err := f.manager.Source("email")
	if err != nil {
		t.Fatal(err)
	}
	keyed := strings.TrimSpace(src.YAML) + "\nkeywords:\n  - value: mailbox\n    boundary: both\n"
	if _, err := f.manager.SaveRule([]byte(keyed), "email"); err != nil {
		t.Fatal(err)
	}
	const field = "token sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA mailbox ada@lab.test"
	s, err := snippetFor(t, f, field, "email", "email_local_part", "ada", strings.Index(field, "ada@"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s.Text, "mailbox") || !strings.Contains(s.Text, "ada@lab.test") || strings.Contains(s.Text, "sk-ant") {
		t.Fatalf("context lost or adjacent secret disclosed: %q", s.Text)
	}
}

func TestSnippetCatalogMacroOnEngine(t *testing.T) {
	f := newServiceFixture(t)
	rule := `{"id":"city_route","category":"PII","action":"enforce","pattern":"(?P<from>{{known_city}})/(?P<to>{{known_city}})","flags":["IGNORECASE"],` +
		`"layout":{"value":"$match","parts":[{"hide":{"capture":"from","type":"city"}},{"literal":"/"},{"hide":{"capture":"to","type":"city"}}]}}`
	if _, err := f.manager.SaveRule([]byte(rule), ""); err != nil {
		t.Fatal(err)
	}
	const field = "москва/Москва"
	s, err := snippetFor(t, f, field, "city_route", "city", "Москва", len("москва/"))
	if err != nil || s.Text != field {
		t.Fatalf("got %q, %v; want %q", s.Text, err, field)
	}
}

// A read-only console (no rule control) still reports the catalog revision.
func TestServicesRevisionWithoutRuleControl(t *testing.T) {
	f := newServiceFixture(t)
	ro := NewServices(instance, "proxy", WithCatalog(f.store, f.manager), nil, WithSnapshots(f.manager.Snapshot))
	c, err := ro.Catalog(as(t, console.ScopeRead), console.Request{Meta: meta})
	if err != nil || c.Revision != f.manager.Snapshot().Revision {
		t.Fatalf("%q %v", c.Revision, err)
	}
	h, err := ro.Status(as(t, console.ScopeRead), console.Request{Meta: meta})
	if err != nil || h.Revision == "" {
		t.Fatalf("%+v %v", h, err)
	}
}

func TestMaskStyleControl(t *testing.T) {
	style := "classic"
	svc := NewServices(instance, "cpa", nil, func() Status {
		return Status{MaskStyle: style}
	}, WithMaskStyleControl(func(_ context.Context, expected, next string) error {
		if expected != style {
			return console.ErrConflict
		}
		style = next
		return nil
	}))
	read := as(t, console.ScopeRead)
	edit := as(t, console.ScopeRead, console.ScopeEdit)
	req := console.MaskStyleRequest{Meta: meta, Style: "enhanced", ExpectedStyle: "classic"}
	if _, err := svc.SetMaskStyle(read, req); !errors.Is(err, console.ErrForbidden) {
		t.Fatalf("read-only mutation: %v", err)
	}
	bad := req
	bad.Style = "other"
	if _, err := svc.SetMaskStyle(edit, bad); !errors.Is(err, console.ErrInvalid) {
		t.Fatalf("invalid style: %v", err)
	}
	if result, err := svc.SetMaskStyle(edit, req); err != nil || result.Style != "enhanced" {
		t.Fatalf("switch: %+v, %v", result, err)
	}
	if _, err := svc.SetMaskStyle(edit, req); !errors.Is(err, console.ErrConflict) {
		t.Fatalf("stale style: %v", err)
	}
	view, err := svc.Status(read, console.Request{Meta: meta})
	if err != nil || view.MaskStyle != "enhanced" {
		t.Fatalf("status: %+v, %v", view, err)
	}
	for _, tc := range []struct {
		ctx  context.Context
		want bool
	}{{read, false}, {edit, true}} {
		caps, err := svc.Capabilities(tc.ctx, console.Request{Meta: meta})
		if err != nil {
			t.Fatal(err)
		}
		var found bool
		for _, op := range caps.Operations {
			found = found || op == console.OpMaskStyleSet
		}
		if found != tc.want {
			t.Fatalf("switch capability = %v, want %v", found, tc.want)
		}
	}
}
