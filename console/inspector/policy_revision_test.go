package inspector

import (
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/engine/rules"
)

func TestPolicyRevisionStatusAndJournalResistReplay(t *testing.T) {
	f := newServiceFixture(t)
	if err := f.manager.AddException(rules.Exception{Value: "secret-token-42"}, rulesmgr.Audit{}); err != nil {
		t.Fatal(err)
	}
	compile := func(m *rulesmgr.Manager) *engine.Policy {
		spec := m.Snapshot().Spec()
		spec.Mode = engine.ObserveMode
		spec.Capture.MaxFindings = 10
		spec.Budget = engine.DefaultBudget()
		p, err := engine.Compile(t.Context(), spec)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	policy := compile(f.manager)
	f.svc.h.info = func() Status { return Status{PolicyRevision: string(policy.Revision())} }
	status, err := f.svc.Status(as(t, console.ScopeRead), console.Request{Meta: meta})
	if err != nil {
		t.Fatal(err)
	}
	writer := journal.NewWriter(f.store, true, true)
	e, err := engine.New(policy, engine.Options{}, engine.Dependencies{Events: journal.NewSink(writer)})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(t.Context())
	ctx := journal.WithExchange(t.Context(), &journal.Exchange{Started: time.Now(), Status: "observed", Format: "openai-chat"})
	begin := e.Begin(ctx, engine.BeginRequest{Scope: engine.Scope{Tenant: "test", Client: "test"}, Correlation: engine.Correlation{ExchangeID: "salt-flow"}, Format: engine.OpenAIChat, Operation: engine.Generate, EndpointID: "openai"})
	if begin.Fault != nil {
		t.Fatal(begin.Fault)
	}
	result := begin.Exchange.Mask(ctx, engine.Document{Format: engine.OpenAIChat, Operation: engine.Generate, Body: []byte(`{"messages":[{"role":"user","content":"secret-token-42 ada@example.com"}]}`)})
	if result.Fault != nil {
		t.Fatal(result.Fault)
	}
	begin.Exchange.Finish(ctx, engine.Delivery{Outcome: engine.DeliveryRejected})
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	flow, err := f.svc.Flow(as(t, console.ScopeRead), console.FlowRequest{Meta: meta, Flow: "salt-flow"})
	if err != nil {
		t.Fatal(err)
	}
	if flow.Revision != string(policy.Revision()) || status.PolicyRevision != flow.Revision {
		t.Fatal("revision lost on status or event path")
	}
	if len(flow.Hits) == 0 {
		t.Fatal("event path did not produce findings")
	}
	for _, hit := range flow.Hits {
		if hit.Revision != flow.Revision {
			t.Fatalf("finding revision %q differs from policy", hit.Revision)
		}
	}
	for _, guess := range []string{"other-token-99", "secret-token-42"} {
		local, err := rulesmgr.New(t.TempDir(), false)
		if err != nil {
			t.Fatal(err)
		}
		if err = local.AddException(rules.Exception{Value: guess}, rulesmgr.Audit{}); err != nil {
			t.Fatal(err)
		}
		unsalted := local.Snapshot().Spec()
		unsalted.RevisionSalt = nil
		unsalted.Mode = engine.ObserveMode
		unsalted.Capture.MaxFindings = 10
		unsalted.Budget = engine.DefaultBudget()
		plain, err := engine.Compile(t.Context(), unsalted)
		if err != nil {
			t.Fatal(err)
		}
		if string(plain.Revision()) == status.PolicyRevision || string(plain.Revision()) == flow.Revision {
			t.Errorf("ORACLE: unsalted reconstruction recovered %q", guess)
		}
		guessed := string(compile(local).Revision())
		if guessed == status.PolicyRevision || guessed == flow.Revision {
			t.Errorf("ORACLE: policy revision recovered %q via status/journal", guess)
		}
	}
	restarted, err := rulesmgr.New(f.manager.Dir(), false)
	if err != nil {
		t.Fatal(err)
	}
	if compile(restarted).Revision() != policy.Revision() {
		t.Fatal("policy revision changed after restart with same salt")
	}
}

func TestLegacyPolicyRevisionsRequireReveal(t *testing.T) {
	f := newServiceFixture(t)
	for _, rev := range []string{"legacy-unsalted", "s1-salted-history"} {
		if err := f.store.Put(t.Context(), journal.Record{ID: rev, Revision: rev, Started: time.Now(), Finished: time.Now(), Hits: []journal.Hit{{ID: rev, RuleID: "removed-private", Revision: rev, SourceRevision: rev}}}); err != nil {
			t.Fatal(err)
		}
		f.svc.h.info = func() Status { return Status{PolicyRevision: rev} }
		for _, reveal := range []bool{false, true} {
			scopes := []console.Scope{console.ScopeRead}
			if reveal {
				scopes = append(scopes, console.ScopeReveal)
			}
			ctx := as(t, scopes...)
			want := rev
			if !reveal && rev == "legacy-unsalted" {
				want = ""
			}
			status, err := f.svc.Status(ctx, console.Request{Meta: meta})
			if err != nil || status.PolicyRevision != want {
				t.Fatalf("status %q reveal=%v: %+v %v", rev, reveal, status, err)
			}
			flow, err := f.svc.Flow(ctx, console.FlowRequest{Meta: meta, Flow: rev})
			if err != nil || flow.Revision != want || len(flow.Hits) != 1 || flow.Hits[0].Revision != want || flow.Hits[0].SourceRevision != want {
				t.Fatalf("flow %q reveal=%v: %+v %v", rev, reveal, flow, err)
			}
			flows, err := f.svc.Flows(ctx, console.FlowQuery{Meta: meta})
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range flows.Items {
				if r.ID == rev && r.Revision != want {
					t.Fatalf("flows leaked %q", r.Revision)
				}
			}
			hits, err := f.svc.Hits(ctx, console.HitsRequest{RuleRequest: console.RuleRequest{Meta: meta, Rule: "removed-private"}})
			if err != nil {
				t.Fatal(err)
			}
			for _, h := range hits.Items {
				if h.FlowID == rev && (h.Revision != want || h.SourceRevision != want) {
					t.Fatalf("hits leaked %+v", h)
				}
			}
			cat, err := f.svc.Catalog(ctx, console.Request{Meta: meta})
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range cat.Rules {
				if r.ID == "removed-private" && r.Revision != want {
					t.Fatalf("catalog revision=%q want %q", r.Revision, want)
				}
			}
		}
	}
}
