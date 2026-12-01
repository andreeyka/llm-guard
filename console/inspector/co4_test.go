package inspector

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/evaluation"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/rulebundle"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/engine/rules"
)

func TestDraftWithoutRevealIgnoresExceptions(t *testing.T) {
	for _, layer := range []string{"console", "pack"} {
		t.Run(layer, func(t *testing.T) {
			f := newServiceFixture(t)
			if layer == "console" {
				if err := f.manager.AddException(rules.Exception{Value: "secret-token-42"}, rulesmgr.Audit{}); err != nil {
					t.Fatal(err)
				}
			} else {
				path := filepath.Join(t.TempDir(), "pack.yaml")
				data := "bundle: 1\nname: team\nversion: v1\nfiles:\n  - name: policy.yaml\n    content: |\n      version: 2\n      exceptions: [{value: secret-token-42}]\n"
				if err := os.WriteFile(path, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
				m, err := rulesmgr.NewWithSources(t.TempDir(), false, t.TempDir(), false, []rulebundle.Pack{{Remote: rulebundle.Remote{Location: rulebundle.Source{Source: path, InsecureUnsigned: true}}}}, nil)
				if err != nil {
					t.Fatal(err)
				}
				f.manager = m
				f.svc.h.control = m
			}
			source := strings.Replace(inventoryRule, "INV-[0-9]{4,}", "[a-z]+-token-[0-9]+", 1)
			if _, err := f.manager.SaveRule([]byte(source), ""); err != nil {
				t.Fatal(err)
			}
			read := as(t, console.ScopeRead, console.ScopeEdit)
			reveal := as(t, console.ScopeRead, console.ScopeEdit, console.ScopeReveal)
			// Alternate access modes to exercise the shared policy cache as well.
			for _, ctx := range []context.Context{reveal, read, reveal, read} {
				run := func(sample string) console.DraftResult {
					d, err := f.svc.Draft(ctx, console.DraftRequest{Meta: meta, Source: source, Replaces: "inventory", Sample: sample})
					if err != nil {
						t.Fatal(err)
					}
					return d
				}
				secret, other := run("secret-token-42"), run("other-token-99")
				p, _ := console.PrincipalFromContext(ctx)
				if has(p, console.ScopeReveal) {
					if len(secret.Alone.Findings) != 0 || len(other.Alone.Findings) != 1 {
						t.Fatal("reveal did not apply exception", secret.Alone, other.Alone)
					}
				} else {
					// Compare structure after accounting for the different input lengths.
					for _, e := range []*console.Evaluation{&secret.Alone, &secret.Current, &secret.Candidate} {
						for i := range e.Findings {
							e.Findings[i].Span.End -= len("secret-token-42") - len("other-token-99")
						}
					}
					for name, pair := range map[string][2]any{"alone": {secret.Alone, other.Alone}, "current": {secret.Current, other.Current}, "candidate": {secret.Candidate, other.Candidate}, "shadowed": {secret.Shadowed, other.Shadowed}, "lost": {secret.Lost, other.Lost}} {
						if !reflect.DeepEqual(pair[0], pair[1]) {
							t.Errorf("%s reveals exception: %+v / %+v", name, pair[0], pair[1])
						}
					}
					if len(secret.Alone.Findings) != 1 || len(secret.Current.Findings) != 1 || len(secret.Candidate.Findings) != 1 {
						t.Error("all policies must ignore exceptions")
					}
				}
			}
		})
	}
}

func TestRuleSourcesWithExamplesNeedReveal(t *testing.T) {
	f := newServiceFixture(t)
	source := strings.Replace(inventoryRule, `"layout":`, `"examples":{"match":["INV-4242"]},"layout":`, 1)
	ctx := as(t, console.ScopeRead, console.ScopeEdit)
	req := console.DraftRequest{Meta: meta, Source: source}
	if _, err := f.svc.Validate(ctx, req); !errors.Is(err, console.ErrForbidden) {
		t.Errorf("validate: %v", err)
	}
	if _, err := f.svc.Draft(ctx, req); !errors.Is(err, console.ErrForbidden) {
		t.Errorf("draft: %v", err)
	}
	if _, err := f.svc.Examples(ctx, console.ExamplesRequest{DraftRequest: console.DraftRequest{Meta: meta, Source: inventoryRule}, Examples: []console.Example{{Text: "INV-4242", Expected: true}}}); !errors.Is(err, console.ErrForbidden) {
		t.Errorf("examples: %v", err)
	}
	mutation := console.Mutation{Meta: meta, ExpectedRevision: f.manager.Snapshot().Revision}
	if _, err := f.svc.Save(ctx, console.SaveRuleRequest{Mutation: mutation, Rule: "inventory", Source: source, Create: true}); !errors.Is(err, console.ErrForbidden) {
		t.Errorf("save create: %v", err)
	}
	if _, ok := f.manager.Snapshot().Rule("inventory"); !ok {
		if _, err := f.manager.SaveRule([]byte(source), ""); err != nil {
			t.Fatal(err)
		}
	}
	mutation.ExpectedRevision = f.manager.Snapshot().Revision
	if _, err := f.svc.Delete(ctx, console.DeleteRuleRequest{Mutation: mutation, Rule: "inventory", ExpectedVersion: f.manager.Snapshot().Versions["inventory"]}); !errors.Is(err, console.ErrForbidden) {
		t.Errorf("delete: %v", err)
	}
}

func TestExceptionsVersionHiddenWithoutReveal(t *testing.T) {
	f := newServiceFixture(t)
	if err := f.manager.AddException(rules.Exception{Value: "secret-token-42"}, rulesmgr.Audit{}); err != nil {
		t.Fatal(err)
	}
	f.svc.h.exceptions = f.manager.Exceptions
	for _, reveal := range []bool{false, true} {
		scopes := []console.Scope{console.ScopeRead}
		if reveal {
			scopes = append(scopes, console.ScopeReveal)
		}
		page, err := f.svc.Exceptions(as(t, scopes...), console.ListRequest{Meta: meta})
		if err != nil || len(page.Items) != 1 {
			t.Fatal(page, err)
		}
		if (page.Items[0].Version != "") != reveal {
			t.Errorf("reveal=%v version=%q", reveal, page.Items[0].Version)
		}
	}
}

func TestExceptionChangeStrictAndSizeFirst(t *testing.T) {
	f := newServiceFixture(t)
	ctx := as(t, console.ScopeRead, console.ScopeEdit, console.ScopeReveal)
	for _, body := range []string{"value: x\nrule: [email]\n", "[" + strings.Repeat("!", 9<<10)} {
		_, err := f.svc.AddException(ctx, console.ExceptionRequest{Mutation: console.Mutation{Meta: meta, ExpectedRevision: f.manager.Snapshot().Revision}, Exception: console.Exception{YAML: body}})
		if !errors.Is(err, console.ErrInvalid) {
			t.Errorf("invalid exception accepted: %v", err)
		}
		if len(body) > maxAuditBody && (err == nil || !strings.Contains(err.Error(), "too large")) {
			t.Errorf("size must precede parsing: %v", err)
		}
	}
}

func TestActiveCatalogRuleVersionFailsClosed(t *testing.T) {
	f := newServiceFixture(t)
	c := WithCatalog(f.store, f.manager)
	for _, ctx := range []context.Context{context.Background(), journal.WithoutOriginals(context.Background())} {
		_, err := c.RuleVersion(ctx, "email", f.manager.Snapshot().Revision)
		if !errors.Is(err, journal.ErrRevealRequired) {
			t.Fatal(err)
		}
	}
	source, err := c.RuleVersion(journal.WithOriginals(context.Background()), "email", f.manager.Snapshot().Revision)
	if err != nil || source == "" {
		t.Fatal("reveal did not return source", err)
	}
}

type countingDraftControl struct {
	RuleControl
	calls int
	after func()
}

func (c *countingDraftControl) Draft(b []byte, id rules.RuleID) (*rulesmgr.Draft, error) {
	c.calls++
	d, err := c.RuleControl.Draft(b, id)
	if c.after != nil {
		c.after()
	}
	return d, err
}

type invalidExceptionControl struct {
	RuleControl
	failure error
}

func (c invalidExceptionControl) Draft([]byte, rules.RuleID) (*rulesmgr.Draft, error) {
	return &rulesmgr.Draft{Current: c.Snapshot()}, c.failure
}

func TestValidateDraftExceptionDiagnosticsContainNoValues(t *testing.T) {
	f := newServiceFixture(t)
	ctx := as(t, console.ScopeRead, console.ScopeEdit)
	const secret = "secret-token-42"
	for _, entry := range []string{
		"{value: [secret-token-42]}",
		"{pattern: '[secret-token-42'}",
		"{value: x, rules: {secret-token-42: x}}",
		"{value: x, types: [secret-token-42]}",
		"{secret-token-42: x}",
	} {
		_, err := rules.Compile(rules.Input{Layers: []rules.LayerFile{{Name: "test.yaml", Data: []byte("version: 2\nexceptions: [" + entry + "]\n")}}})
		if err == nil {
			t.Fatal("fixture should reject exception", entry)
		}
		f.svc.h.control = invalidExceptionControl{RuleControl: f.manager, failure: err}
		req := console.DraftRequest{Meta: meta, Source: inventoryRule}
		v, err := f.svc.Validate(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		d, err := f.svc.Draft(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		if v.Valid || d.Validation.Valid || len(v.Problems) == 0 || len(d.Validation.Problems) == 0 {
			t.Fatal("diagnostic lost")
		}
		for _, out := range []any{v, d} {
			b, err := json.Marshal(out)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), secret) {
				t.Fatalf("exception value in response: %s", b)
			}
		}
	}
}

func TestServicesDraftCompilesOnce(t *testing.T) {
	f := newServiceFixture(t)
	withoutEvaluationDeadline(f)
	initial := f.manager.Snapshot().Revision
	c := &countingDraftControl{RuleControl: f.manager}
	c.after = func() {
		if c.calls == 1 {
			if err := f.manager.SetActionsFor([]rules.RuleID{"email"}, rules.Disabled, 0, rulesmgr.Audit{}); err != nil {
				t.Fatal(err)
			}
		}
	}
	f.svc.h.control = c
	out, err := f.svc.Draft(as(t, console.ScopeRead, console.ScopeEdit), console.DraftRequest{Meta: meta, Source: inventoryRule, Sample: "ada@lab.test"})
	if err != nil {
		t.Fatal(err)
	}
	if c.calls != 1 {
		t.Errorf("compiled %d drafts", c.calls)
	}
	if out.Revision != initial || len(out.Current.Findings) == 0 {
		t.Errorf("mixed snapshots: %+v", out)
	}
}

// Snapshot consistency tests exercise the real engine but not production wall
// clock limits: a busy race runner must not turn them into timeout tests.
type untimedEvaluator struct{ service *evaluation.Service }

func (e untimedEvaluator) Evaluate(ctx context.Context, p *engine.Policy, req engine.EvaluationRequest) engine.EvaluationResult {
	res, err := e.service.Evaluate(context.WithoutCancel(ctx), p, req)
	if err != nil {
		res.Fault = evaluation.Fault(err)
		res.Accepted = false
	}
	return res
}

func withoutEvaluationDeadline(f *serviceFixture) {
	f.svc.h.eval = evaluation.New(untimedEvaluator{f.svc.h.eval}, func(ctx context.Context, spec engine.PolicySpec) (*engine.Policy, error) {
		return engine.Compile(context.WithoutCancel(ctx), spec)
	})
}

func TestBacktestUsesDraftSnapshotRevision(t *testing.T) {
	f := newServiceFixture(t)
	withoutEvaluationDeadline(f)
	initial := f.manager.Snapshot().Revision
	c := &countingDraftControl{RuleControl: f.manager}
	c.after = func() {
		if err := f.manager.SetActionsFor([]rules.RuleID{"email"}, rules.Disabled, 0, rulesmgr.Audit{}); err != nil {
			t.Fatal(err)
		}
	}
	f.svc.h.control = c
	out, err := f.svc.Backtest(as(t, console.ScopeRead, console.ScopeEdit, console.ScopeReveal), console.BacktestRequest{
		DraftRequest: console.DraftRequest{Meta: meta, Source: inventoryRule},
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.calls != 1 || f.manager.Snapshot().Revision == initial || out.Revision != initial {
		t.Fatalf("backtest used inconsistent snapshots: calls=%d initial=%s current=%s response=%s", c.calls, initial, f.manager.Snapshot().Revision, out.Revision)
	}
}

func TestContractHandlerRequiresJSON(t *testing.T) {
	f := newServiceFixture(t)
	id := console.LocalIdentity{Credential: hexKey(consoleKey), Subject: "admin", InstanceID: instance, Grants: []console.Scope{console.ScopeRead, console.ScopeEdit}}
	h, err := f.svc.ContractHandler("/console/v1/", BearerL(id))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(console.DraftRequest{Meta: meta, Source: inventoryRule})
	for _, media := range []string{"text/plain", "", "application/json; charset=utf-8"} {
		r := httptest.NewRequest(http.MethodPost, "/console/v1/rule-validate", strings.NewReader(string(body)))
		r.Header.Set("Authorization", "Bearer "+consoleKey)
		r.Header.Set("Content-Type", media)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if strings.HasPrefix(media, "application/json") {
			if w.Code != 200 {
				t.Fatal(w.Code, w.Body)
			}
		} else if w.Code != 400 && w.Code != 415 {
			t.Errorf("%q accepted: %d", media, w.Code)
		}
	}
	r := httptest.NewRequest(http.MethodHead, "/console/v1/status?schema=1&instance_id="+instance, nil)
	r.Header.Set("Authorization", "Bearer "+consoleKey)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatal("HEAD must not require a body media type", w.Code, w.Body)
	}
}
