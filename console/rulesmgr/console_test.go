package rulesmgr

import (
	"context"
	"errors"
	"fmt"
	"github.com/andreeyka/llm-guard/console/rulebundle"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/engine/rules"
)

const inventory = `{"id":"inventory","category":"PII","action":"enforce","pattern":"INV-[0-9]{4,}",
  "layout":{"value":"$match","parts":[{"hide":{"capture":"$value","type":"asset_id"}}]}}`

// findings evaluates text against the candidate catalog of a draft on the
// public engine API, as the console's sample evaluation does.
func findings(t *testing.T, d *Draft, text string) []engine.Finding {
	t.Helper()
	spec := d.Candidate.Spec()
	spec.Mode, spec.Budget = engine.ObserveMode, engine.DefaultBudget()
	p, err := engine.Compile(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	e, err := engine.New(p, engine.Options{}, engine.Dependencies{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(context.Background())
	res := e.Evaluate(t.Context(), p, engine.EvaluationRequest{Kind: engine.EvaluateDraft,
		Draft: &engine.DraftRequest{Draft: p, Cases: []engine.EvaluationCase{{ID: "sample", Sample: &engine.FieldSample{Text: text, Mode: engine.SelectorOnlySample}}}}})
	if res.Fault != nil || !res.Accepted || len(res.Draft) != 1 {
		t.Fatalf("evaluate: %+v", res)
	}
	var out []engine.Finding
	for _, f := range res.Draft[0].Draft {
		out = append(out, f.Findings...)
	}
	return out
}

func TestEditorCreatesAndDeletesRule(t *testing.T) {
	dir := t.TempDir()
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	before := m.Snapshot()
	d, err := m.Draft([]byte(inventory), "")
	if err != nil {
		t.Fatal(err)
	}
	if f := findings(t, d, "see INV-12345 now"); len(f) != 1 || f[0].RuleID != "inventory" {
		t.Fatalf("%+v", f)
	}
	if m.Snapshot() != before {
		t.Fatal("draft published a snapshot")
	}
	if _, err := os.Stat(filepath.Join(dir, RulesFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("draft wrote the rules file")
	}
	if _, err = m.SaveRule([]byte(inventory), ""); err != nil {
		t.Fatal(err)
	}
	src, err := m.Source("inventory")
	if err != nil || !src.Console || !src.Editable || src.Builtin {
		t.Fatalf("%+v %v", src, err)
	}
	if _, err = m.SaveRule([]byte(inventory), ""); !errors.Is(err, ErrRuleExists) {
		t.Fatal(err)
	}
	// A restart reads the same rule back from disk.
	again, err := New(dir, false)
	if err != nil || again.Snapshot().Revision != m.Snapshot().Revision {
		t.Fatal(err)
	}
	if err = m.DeleteRule("inventory"); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Snapshot().Sources["inventory"]; ok || m.Snapshot().Revision != before.Revision {
		t.Fatal("rule still present")
	}
}

func TestEditorOverridesBuiltin(t *testing.T) {
	dir := t.TempDir()
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	base := m.Snapshot()
	if err = m.SetAction("email", "disabled"); err != nil {
		t.Fatal(err)
	}
	src, err := m.Source("email")
	if err != nil || !src.Builtin || src.BaseYAML == "" || !src.Console || !strings.Contains(src.Patch, "action: disabled") {
		t.Fatalf("%+v %v", src, err)
	}
	edited := strings.Replace(src.BaseYAML, "min_length: 6", "min_length: 8", 1)
	if _, err = m.SaveRule([]byte(edited), "email"); err != nil {
		t.Fatal(err)
	}
	snap := m.Snapshot()
	if !strings.Contains(snap.RuleYAML["email"], "min_length: 8") || !strings.Contains(snap.RuleYAML["email"], "action: enforce") {
		t.Fatal(snap.RuleYAML["email"])
	}
	if len(snap.Configured) != 0 {
		t.Fatal("save kept the console switch", snap.Configured)
	}
	// The console keeps only what differs from the built-in rule.
	raw, _ := os.ReadFile(filepath.Join(dir, RulesFile))
	if !strings.Contains(string(raw), "override: true") || !strings.Contains(string(raw), "min_length: 8") || strings.Contains(string(raw), "pattern") {
		t.Fatal(string(raw))
	}
	if _, err = m.SaveRule([]byte(strings.Replace(edited, "id: email", "id: email2", 1)), "email"); !errors.Is(err, ErrRename) {
		t.Fatal(err)
	}
	if err = m.DeleteRule("email"); err != nil {
		t.Fatal(err)
	}
	if m.Snapshot().Revision != base.Revision {
		t.Fatal("reset did not restore the built-in rule")
	}
	if err = m.DeleteRule("email"); !errors.Is(err, ErrNotConsole) {
		t.Fatal(err)
	}
}

func TestConsoleLayersOverHandWrittenFiles(t *testing.T) {
	dir := t.TempDir()
	local := doc("{id: email, override: true, action: disabled, min_length: 7}")
	if err := os.WriteFile(filepath.Join(dir, "local.yaml"), local, 0600); err != nil {
		t.Fatal(err)
	}
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.SetAction("email", "enforce"); err != nil {
		t.Fatal(err)
	}
	src, err := m.Source("email")
	if err != nil || src.File != RulesFile || strings.Join(src.Layers, ",") != "local.yaml,"+RulesFile || !strings.Contains(src.BaseYAML, "action: disabled") {
		t.Fatalf("%+v %v", src, err)
	}
	if !strings.Contains(src.YAML, "min_length: 7") || m.Snapshot().Configured["email"] != "disabled" {
		t.Fatal(src.YAML)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "local.yaml")); string(raw) != string(local) {
		t.Fatal("console rewrote a hand-written file")
	}
	if err = m.DeleteRule("email"); err != nil || !strings.Contains(m.Snapshot().RuleYAML["email"], "action: disabled") {
		t.Fatal(err)
	}
}

func TestConsoleRefusesToOverwriteHandEdits(t *testing.T) {
	dir := t.TempDir()
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.SetAction("email", "disabled"); err != nil {
		t.Fatal(err)
	}
	edited := doc("{id: phone_international, override: true, action: disabled}")
	if err = os.WriteFile(filepath.Join(dir, RulesFile), edited, 0600); err != nil {
		t.Fatal(err)
	}
	if err = m.SetAction("email", "enforce"); !errors.Is(err, ErrConsoleChanged) {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, RulesFile)); string(raw) != string(edited) {
		t.Fatal("hand edit lost")
	}
	if err = m.Reload(); err != nil || !strings.Contains(m.Snapshot().RuleYAML["phone_international"], "action: disabled") {
		t.Fatal(err)
	}
}

func TestBulkSwitchIsAtomic(t *testing.T) {
	dir := t.TempDir()
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	before := m.Snapshot()
	if err = m.SetActions([]rules.RuleID{"email", "absent"}, "disabled"); !errors.Is(err, ErrUnknownRule) || m.Snapshot() != before {
		t.Fatal("partial bulk switch", err)
	}
	if err = m.SetActions([]rules.RuleID{"email", "phone_international", "email"}, "disabled"); err != nil {
		t.Fatal(err)
	}
	snap := m.Snapshot()
	if len(snap.Configured) != 2 || snap.Configured["phone_international"] != "enforce" {
		t.Fatal(snap.Configured)
	}
}

func TestOrphanPatchesWait(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("local.yaml", doc(added))
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.SetAction("local-foo", "disabled"); err != nil {
		t.Fatal(err)
	}
	write("local.yaml", []byte("version: 2\nrules: []\n"))
	if err = m.Reload(); err != nil {
		t.Fatal(err)
	}
	if s := m.Status(); len(s.Orphans) != 1 || s.Orphans[0] != "local-foo" {
		t.Fatalf("%+v", s.Orphans)
	}
	write("local.yaml", doc(added))
	if err = m.Reload(); err != nil || !strings.Contains(m.Snapshot().RuleYAML["local-foo"], "action: disabled") {
		t.Fatal("patch did not return", err)
	}
}

func TestExamplesGateTheCatalog(t *testing.T) {
	dir := t.TempDir()
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	good := strings.Replace(inventory, `"layout"`, `"examples":{"match":["see INV-1234"],"skip":["INV-12"]},"layout"`, 1)
	if _, err = m.SaveRule([]byte(good), ""); err != nil {
		t.Fatal(err)
	}
	bad := strings.Replace(good, `"INV-12"]`, `"INV-9999"]`, 1)
	_, err = m.SaveRule([]byte(bad), "inventory")
	var ce *rules.ConfigError
	if !errors.As(err, &ce) || ce.Kind != rules.ConfigErrorExample || ce.Field != "examples.skip[0]" {
		t.Fatal(err)
	}
}

func TestStatusReportsFailuresAndPendingFiles(t *testing.T) {
	dir := t.TempDir()
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	var problems []*Problem
	m.OnReloadProblem(func(p *Problem) { problems = append(problems, p) })
	if s := m.Status(); s.Error != nil || len(s.Changed) != 0 || s.LoadedBy != TriggerStartup {
		t.Fatalf("%+v", s)
	}
	if err = os.WriteFile(filepath.Join(dir, "local.yaml"), doc("{id: email, override: true, colour: red}"), 0600); err != nil {
		t.Fatal(err)
	}
	if s := m.Status(); len(s.Changed) != 1 || s.Changed[0] != (FileChange{"rules/local.yaml", "added"}) {
		t.Fatalf("%+v", s.Changed)
	}
	if err = m.ReloadBy(TriggerManual); err == nil {
		t.Fatal("bad file loaded")
	}
	s := m.Status()
	if s.Error == nil || s.Error.File != "local.yaml" || s.Error.Rule != "email" || s.Error.Field != "colour" || s.AttemptBy != TriggerManual || s.LoadedBy != TriggerStartup {
		t.Fatalf("%+v %+v", s, s.Error)
	}
	if err = os.WriteFile(filepath.Join(dir, "local.yaml"), doc("{id: email, override: true, action: disabled}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = m.ReloadBy(TriggerManual); err != nil {
		t.Fatal(err)
	}
	if s = m.Status(); s.Error != nil || len(s.Changed) != 0 || len(s.Files) < 4 {
		t.Fatalf("%+v", s)
	}
	if len(problems) != 2 || problems[0] == nil || problems[1] != nil {
		t.Fatalf("unexpected reload transitions: %+v", problems)
	}

}

func TestWatchPicksUpChanges(t *testing.T) {
	dir := t.TempDir()
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	problems := make(chan *Problem, 2)
	m.OnReloadProblem(func(p *Problem) { problems <- p })
	stop := make(chan struct{})
	defer close(stop)
	go m.Watch(stop, 10*time.Millisecond)
	wait := func(ok func() bool) bool {
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if ok() {
				return true
			}
		}
		return false
	}
	if err = os.WriteFile(filepath.Join(dir, "local.yaml"), doc("{id: email, override: true, action: disabled}"), 0600); err != nil {
		t.Fatal(err)
	}
	if !wait(func() bool { return strings.Contains(m.Snapshot().RuleYAML["email"], "action: disabled") }) {
		t.Fatal("change not picked up")
	}
	if s := m.Status(); s.LoadedBy != TriggerWatch {
		t.Fatalf("%+v", s)
	}
	// A broken file is reported once and not retried until it changes.
	if err = os.WriteFile(filepath.Join(dir, "local.yaml"), []byte("version: ["), 0600); err != nil {
		t.Fatal(err)
	}
	if !wait(func() bool { return m.Status().Error != nil }) {
		t.Fatal("failure not reported")
	}
	first := m.Status().AttemptAt
	if err := m.SetAction("email", "observe"); err != nil {
		t.Fatal(err)
	}
	if s := m.Status(); s.Error == nil || s.AttemptAt != first || s.AttemptBy != TriggerWatch || s.LoadedBy != TriggerConsole {
		t.Fatalf("console edit discarded disk failure: %+v", s)
	}
	time.Sleep(60 * time.Millisecond)
	if m.Status().AttemptAt != first {
		t.Fatal("broken files retried")
	}
	// Putting the loaded file back clears the failure without a reload.
	if err = os.WriteFile(filepath.Join(dir, "local.yaml"), doc("{id: email, override: true, action: disabled}"), 0600); err != nil {
		t.Fatal(err)
	}
	if !wait(func() bool { return m.Status().Error == nil }) {
		t.Fatal("stale failure kept")
	}
	for _, failed := range []bool{true, false} {
		select {
		case p := <-problems:
			if (p != nil) != failed || (failed && p.File != "local.yaml") {
				t.Fatalf("unexpected reload problem: %+v", p)
			}
		case <-time.After(time.Second):
			t.Fatal("missing reload notification")
		}
	}

}

func TestEditorErrorsNameTheField(t *testing.T) {
	m, err := New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	for source, field := range map[string]string{
		strings.Replace(inventory, `"INV-[0-9]{4,}"`, `"INV-[0-9"`, 1): "pattern",
		strings.Replace(inventory, `"asset_id"`, `"secret"`, 1):        "layout.parts[0].hide.type",
		strings.Replace(inventory, `"id"`, `"title":"a\nb","id"`, 1):   "title",
		strings.Replace(inventory, `"action"`, `"actoin"`, 1):          "actoin",
		strings.Replace(inventory, `"$value"`, `"nope"`, 1):            "layout.parts[0].hide.capture",
	} {
		_, err := m.Draft([]byte(source), "")
		var ce *rules.ConfigError
		if !errors.As(err, &ce) || ce.Field != field {
			t.Errorf("%s: %v, want field %s", source, err, field)
		}
	}
}

func TestInstallSyncsDirectory(t *testing.T) {
	original := syncDir
	defer func() { syncDir = original }()
	calls := map[string]int{}
	syncDir = func(dir string) error { calls[dir]++; return nil }
	check := func(dir string, operation func() error) {
		t.Helper()
		before := calls[dir]
		if err := operation(); err != nil {
			t.Fatal(err)
		}
		if calls[dir] == before {
			t.Errorf("directory %s was not synced", dir)
		}
	}
	m := promotionManager(t, nil)
	check(m.Dir(), func() error { _, err := m.SaveRule([]byte(inventory), ""); return err })
	check(m.Dir(), func() error { return m.DeleteRule("inventory") })
	for _, existing := range []bool{false, true} {
		t.Run(fmt.Sprint("project-existing=", existing), func(t *testing.T) {
			dir := t.TempDir()
			expected := ""
			if existing {
				if err := os.WriteFile(filepath.Join(dir, "team.yaml"), []byte("old"), 0600); err != nil {
					t.Fatal(err)
				}
				expected = digest([]byte("old"))
			}
			check(dir, func() error {
				return installProjectFile(dir, "team.yaml", []byte("new"), 0600, expected, ErrConsoleChanged)
			})
		})
	}
	check(m.Dir(), func() error { return replaceAtomic(m.Dir(), "atomic.yaml", []byte("new"), 0600) })
	t.Run("pack", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(t.TempDir(), "pack.yaml")
		packFile(t, path, "v1", "observe")
		packs := []rulebundle.Pack{{Remote: rulebundle.Remote{Location: rulebundle.Source{Source: path, InsecureUnsigned: true}}, Update: "manual"}}
		check(filepath.Join(dir, ".packs"), func() error { _, err := NewWithSources(dir, false, t.TempDir(), false, packs, nil); return err })
	})
	t.Run("committed-sync-error", func(t *testing.T) {
		var log strings.Builder
		logger := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
		defer slog.SetDefault(logger)
		syncDir = func(dir string) error { calls[dir]++; return errors.New("injected directory sync failure") }
		check(m.Dir(), func() error { _, err := m.SaveRule([]byte(inventory), ""); return err })
		if _, ok := m.Snapshot().Sources["inventory"]; !ok {
			t.Fatal("committed rule was not published")
		}
		if !strings.Contains(log.String(), "injected directory sync failure") {
			t.Fatal("missing durability warning")
		}
	})
}
