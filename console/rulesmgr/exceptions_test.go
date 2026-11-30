package rulesmgr

import (
	"context"
	"errors"
	"github.com/andreeyka/llm-guard/engine"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine/catalog"
	"github.com/andreeyka/llm-guard/engine/domain"
)

func TestExceptionEditsPreserveLayersAndTemporaryActions(t *testing.T) {
	dir := t.TempDir()
	project := []byte("version: 2\nexceptions:\n  - {value: example, types: [asset_id]}\n")
	writeRules(t, dir, "local.yaml", project)
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	projectEntry := catalog.Exception{Value: "example", Types: []domain.EntityType{"asset_id"}}
	if err := m.RemoveException(projectEntry, Audit{}); !errors.Is(err, ErrExceptionNotFound) {
		t.Fatalf("remove project entry: %v", err)
	}
	if err := m.SetActionsFor([]domain.RuleID{"email"}, domain.Observe, time.Minute, Audit{}); err != nil {
		t.Fatal(err)
	}
	deadline := m.Snapshot().Expires["email"]
	old := m.Snapshot()
	audit := Audit{Actor: "Alice", Reason: "test tenant", Remote: "127.0.0.1"}
	exception := catalog.Exception{Pattern: "fixture-[0-9]+", Note: "fixture"}
	var change Change
	m.OnChange(func(c Change) { change = c })
	if err := m.AddException(exception, audit); err != nil {
		t.Fatal(err)
	}
	if change.Audit != audit || change.Trigger != TriggerConsole || change.Previous != old ||
		change.Next.Revision == old.Revision || change.Next.ExceptionsYAML == old.ExceptionsYAML ||
		change.Next.Versions["email"] != old.Versions["email"] || !change.Next.Expires["email"].Equal(deadline) {
		t.Fatal("exception edit did not preserve attribution, versions and deadline")
	}
	if err := m.AddException(exception, audit); !errors.Is(err, ErrExceptionExists) {
		t.Fatal(err)
	}
	now := deadline
	m.now = func() time.Time { return now }
	if err := m.expire(); err != nil {
		t.Fatal(err)
	}
	m, err = New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	list := m.Exceptions()
	if len(list) != 2 || list[0].Console || !list[1].Console || list[0].Value != "example" || list[1].Note != "fixture" {
		t.Fatalf("exceptions after expiry and restart: %+v", list)
	}
	list[0].Types[0] = "mutated"
	if m.Exceptions()[0].Types[0] != "asset_id" {
		t.Fatal("list mutated running snapshot")
	}
	if err := m.RemoveException(exception, audit); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, RulesFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if saved, err := os.ReadFile(filepath.Join(dir, "local.yaml")); err != nil || string(saved) != string(project) {
		t.Fatal(string(saved), err)
	}
}

func TestStaleExceptionEditPreservesDiskAndSnapshot(t *testing.T) {
	dir := t.TempDir()
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	exception := catalog.Exception{Value: "console"}
	if err := m.AddException(exception, Audit{}); err != nil {
		t.Fatal(err)
	}
	before := m.Snapshot()
	raw := []byte("version: 2\nexceptions: [{value: hand-edited}]\n")
	writeRules(t, dir, RulesFile, raw)
	if err := m.RemoveException(exception, Audit{}); !errors.Is(err, ErrConsoleChanged) {
		t.Fatal(err)
	}
	if m.Snapshot() != before {
		t.Fatal("stale removal changed snapshot")
	}
	if actual, err := os.ReadFile(filepath.Join(dir, RulesFile)); err != nil || string(actual) != string(raw) {
		t.Fatal(string(actual), err)
	}
	watched := make(chan struct{}, 1)
	m.OnChange(func(c Change) {
		if c.Trigger == TriggerWatch {
			watched <- struct{}{}
		}
	})
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		m.Watch(stop, 10*time.Millisecond)
	}()
	select {
	case <-watched:
	case <-time.After(5 * time.Second):
		t.Error("watch did not load exception-only edit")
	}
	close(stop)
	<-stopped
	list := m.Exceptions()
	if len(list) != 1 || list[0].Value != "hand-edited" || !list[0].Console || m.Snapshot().Revision == before.Revision {
		t.Fatal(list)
	}
	if err := m.AddException(catalog.Exception{Pattern: "("}, Audit{}); err == nil {
		t.Fatal("accepted invalid pattern")
	}
	if len(m.Exceptions()) != 1 {
		t.Fatal("invalid edit published")
	}
}

func TestIsolatedDraftAndExamplesApplyExceptions(t *testing.T) {
	dir := t.TempDir()
	writeRules(t, dir, "exceptions.yaml", []byte("version: 2\nexceptions: [{value: INV-1234, rules: [inventory]}]\n"))
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	source := strings.Replace(inventory, `"layout"`, `"examples":{"match":["INV-3333"],"skip":["INV-1234"]},"layout"`, 1)
	draft, err := m.Draft([]byte(source), "")
	if err != nil {
		t.Fatal(err)
	}
	// The alone policy holds only the draft, enforced, and the effective
	// exceptions: it must not fall back to the shipped catalog.
	if draft.Alone.Builtins == nil {
		t.Fatal("alone policy would compile the shipped catalog")
	}
	spec := draft.Alone
	spec.Budget = engine.DefaultBudget()
	policy, err := engine.Compile(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	e, err := engine.New(policy, engine.Options{}, engine.Dependencies{Keys: testKeys{}})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(t.Context())
	for text, want := range map[string]bool{"see INV-1234": false, "see INV-3333": true, "mail ada@lab.test": false} {
		res := e.Evaluate(t.Context(), policy, engine.EvaluationRequest{Kind: engine.EvaluateExamples, Examples: &engine.ExamplesRequest{
			Cases: []engine.ExampleCase{{Name: text, WantMatch: want, Sample: &engine.FieldSample{Text: text, Mode: engine.SelectorOnlySample}}}}})
		if res.Fault != nil || len(res.Examples) != 1 || res.Examples[0].Matched != want {
			t.Fatalf("%q: %+v %v", text, res.Examples, res.Fault)
		}
	}
}

func TestVersionedExampleEditPreservesTemporaryAction(t *testing.T) {
	m, err := New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetAction("email", domain.Disabled); err != nil {
		t.Fatal(err)
	}
	if err := m.SetActionsFor([]domain.RuleID{"email"}, domain.Observe, time.Minute, Audit{}); err != nil {
		t.Fatal(err)
	}
	s := m.Snapshot()
	source := []byte(s.RuleYAML["email"] + "examples:\n    match: [mail@example.test]\n")
	if _, err := m.SaveRuleAtVersion(source, "email", s.Versions["email"], Audit{}); err != nil {
		t.Fatal(err)
	}
	now := s.Expires["email"]
	if !now.Equal(m.Snapshot().Expires["email"]) {
		t.Fatal("edit cleared expiry")
	}
	if _, err := m.SaveRuleAtVersion(source, "email", s.Versions["email"], Audit{}); !errors.Is(err, ErrRuleChanged) {
		t.Fatalf("stale edit: %v", err)
	}
	m.now = func() time.Time { return now }
	if err := m.expire(); err != nil {
		t.Fatal(err)
	}
	rule, _ := m.Snapshot().Rule("email")
	if rule.Action != domain.Disabled || len(rule.Examples.Match) != 1 {
		t.Fatal(rule)
	}
}

func TestExceptionPreservesMultilineText(t *testing.T) {
	dir := t.TempDir()
	// The writer must also preserve literal scalars from hand-edited console YAML.
	writeRules(t, dir, RulesFile, []byte("version: 2\nexceptions:\n  - value: hand\n    note: |-\n\n      first\n      second\n"))
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	entry := catalog.Exception{Pattern: "\nA", Note: "\nmultiline\nnote"}
	if err := m.AddException(entry, Audit{}); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(); err != nil {
		t.Fatal(err)
	}
	if list := m.Exceptions(); len(list) != 2 || list[0].Note != "\nfirst\nsecond" || !equalException(list[1].Exception, entry) {
		t.Fatal("changed exception text")
	}
}

// testKeys supplies fixed marker material for engines built in tests.
type testKeys struct{}

func (testKeys) Current(context.Context, engine.Scope) (engine.KeyMaterial, error) {
	return engine.KeyMaterial{ID: "test", Bytes: make([]byte, 32)}, nil
}
