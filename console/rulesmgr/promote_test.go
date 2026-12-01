package rulesmgr

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine/rules"
)

func promotionManager(t *testing.T, files map[string][]byte) *Manager {
	t.Helper()
	dir := t.TempDir()
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0640); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(dir, name), 0640); err != nil {
			t.Fatal(err)
		}
	}
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestPromoteAllToNewFile(t *testing.T) {
	m := promotionManager(t, map[string][]byte{RulesFile: doc(added, "{id: email, override: true, action: observe}")})
	before := m.Snapshot()
	audit := Audit{Actor: "reviewer", Reason: "reviewed", Remote: "127.0.0.1"}
	var observed Change
	m.OnChange(func(c Change) { observed = c })
	var log strings.Builder
	logger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(logger)
	target := "team.yaml"
	if err := m.Promote(target, nil, audit); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"trigger=promote", "target=team.yaml", "actor=reviewer", "reason=reviewed", "remote=127.0.0.1"} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("audit log missing %s", want)
		}
	}
	next := m.Snapshot()
	if next.Revision != before.Revision || next.Sources["local-foo"].File != target || next.Sources["email"].File != target {
		t.Fatalf("wrong revision or sources after promotion")
	}
	if observed.Trigger != TriggerPromote || observed.Audit != audit || observed.Previous != before || observed.Next != next {
		t.Fatal("missing audited publication")
	}
	if _, err := os.Stat(filepath.Join(m.Dir(), RulesFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("empty console was not removed", err)
	}
	if len(m.Status().Changed) != 0 {
		t.Fatal("promotion left pending files")
	}
	if err := m.Reload(); err != nil || m.Snapshot().Revision != before.Revision {
		t.Fatal("promoted files failed to round trip", err)
	}
}

func TestPromoteSelectedIntoProject(t *testing.T) {
	const existing = "# team settings\nversion: 2 # schema\nrules:\n  # customers\n  - {id: email, override: true, title: Mail, action: disabled} # keep\n  - {id: phone_international, override: true, min_length: 9}\n"
	m := promotionManager(t, map[string][]byte{
		"Team.yaml": []byte(existing),
		RulesFile:   doc("{id: email, override: true, action: observe}", added, "{id: phone_international, override: true, action: observe}"),
	})
	before := m.Snapshot()
	selected := []rules.RuleID{"local-foo", "email"}
	if err := m.Promote("Team.yaml", selected, Audit{}); err != nil {
		t.Fatal(err)
	}
	src, err := m.Source("phone_international")
	if err != nil || !src.Console || before.Revision != m.Snapshot().Revision {
		t.Fatal("lost unselected patch or changed catalog", err)
	}
	path := filepath.Join(m.Dir(), "Team.yaml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, keep := range []string{"# team settings", "# schema", "# customers", "# keep", "title: Mail", "min_length: 9", "action: observe", "local-foo"} {
		if !strings.Contains(string(raw), keep) {
			t.Errorf("target lost %q:\n%s", keep, raw)
		}
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0640 {
		t.Fatal("target permissions changed", err)
	}
	if err := m.Reload(); err != nil || m.Snapshot().Revision != before.Revision {
		t.Fatal(err)
	}
}

func TestPromoteRefusesLayeringAndTemporaryRules(t *testing.T) {
	m := promotionManager(t, map[string][]byte{
		"z.yaml":  doc("{id: email, override: true, action: disabled}"),
		RulesFile: doc("{id: email, override: true, action: observe}"),
	})
	before := m.Snapshot()
	err := m.Promote("a.yaml", nil, Audit{})
	if !errors.Is(err, ErrPromotionConflict) || !strings.Contains(err.Error(), "z.yaml") || !strings.Contains(err.Error(), "a.yaml") {
		t.Fatal(err)
	}
	if m.Snapshot() != before || len(m.Status().Changed) != 0 {
		t.Fatal("rejected move changed files")
	}
	if err := m.SetActionsFor([]rules.RuleID{"email"}, "disabled", time.Hour, Audit{}); err != nil {
		t.Fatal(err)
	}
	if err := m.Promote("z.yaml", nil, Audit{}); !errors.Is(err, ErrPromotionConflict) {
		t.Fatal("temporary switch promoted", err)
	}
}

func TestPromoteRefusesDiskChanges(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{{RulesFile, ErrConsoleChanged}, {"team.yaml", ErrTargetChanged}, {"new.yaml", ErrTargetChanged}} {
		t.Run(tc.name, func(t *testing.T) {
			m := promotionManager(t, map[string][]byte{"team.yaml": doc(added), RulesFile: doc("{id: email, override: true, action: observe}")})
			before := m.Snapshot()
			data := doc("{id: email, override: true, title: edited}")
			if err := os.WriteFile(filepath.Join(m.Dir(), tc.name), data, 0600); err != nil {
				t.Fatal(err)
			}
			target := tc.name
			if target == RulesFile {
				target = "team.yaml"
			}
			if err := m.Promote(target, nil, Audit{}); !errors.Is(err, tc.want) {
				t.Fatal(err)
			}
			if m.Snapshot() != before || len(m.Status().Changed) != 1 {
				t.Fatal("changed other files or published a snapshot")
			}
		})
	}
}

func TestPromoteReadOnly(t *testing.T) {
	for _, dir := range []bool{true, false} {
		m := promotionManager(t, map[string][]byte{"team.yaml": doc(added), RulesFile: doc("{id: email, override: true, action: observe}")})
		path, mode := filepath.Join(m.Dir(), "team.yaml"), os.FileMode(0444)
		if dir {
			path, mode = m.Dir(), 0555
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(path, 0700) })
		b := m.Snapshot()
		if _, err := m.PromotionPatch("team.yaml", nil); err != nil {
			t.Fatal(err)
		}
		if err := m.Promote("team.yaml", nil, Audit{}); !errors.Is(err, ErrPromotionReadOnly) {
			t.Fatal(err)
		}
		if m.Snapshot() != b || len(m.Status().Changed) != 0 {
			t.Fatal("read-only move changed files")
		}
	}
}

func TestPromotionValidatesTargetAndSelection(t *testing.T) {
	m := promotionManager(t, map[string][]byte{RulesFile: doc(added)})
	for _, target := range []string{"../a.yaml", ".foo.yaml", RulesFile, "new.YAML", "bad name.yaml", ""} {
		if _, err := m.PromotionPatch(target, nil); !errors.Is(err, ErrPromotionTarget) {
			t.Error(target, err)
		}
	}
	for _, ids := range [][]rules.RuleID{{}, {"email"}, {"local-foo", "absent"}} {
		if err := m.Promote("project.yaml", ids, Audit{}); err == nil {
			t.Error(ids)
		}
	}
	if !slices.Equal(m.Snapshot().Sources["local-foo"].Layers, []string{RulesFile}) {
		t.Fatal("source changed")
	}
}

func TestInterruptedPromotionRecoversConsoleCreatedRule(t *testing.T) {
	console := append(doc(added, "{id: email, override: true, action: observe}"), []byte("exceptions: [{value: public-demo}]\n")...)
	m := promotionManager(t, map[string][]byte{RulesFile: console})
	before := m.Snapshot()
	p, err := m.preparePromotion(before, "team.yaml", []rules.RuleID{"local-foo"})
	if err != nil {
		t.Fatal(err)
	}
	if err = m.rememberPromotion("team.yaml", before, p, Audit{}); err != nil {
		t.Fatal(err)
	}
	// A process exit after installing the target leaves two full definitions.
	if err = os.WriteFile(filepath.Join(m.Dir(), "team.yaml"), p.after, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Check(m.Dir(), false, t.TempDir(), false); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(filepath.Join(m.Dir(), RulesFile)); err != nil || !strings.Contains(string(raw), "local-foo") {
		t.Fatal("check wrote files", err)
	}
	restarted, err := New(m.Dir(), false)
	if err != nil {
		t.Fatal(err)
	}
	if restarted.Snapshot().Revision != before.Revision || restarted.Snapshot().Sources["local-foo"].File != "team.yaml" || restarted.Snapshot().Sources["email"].File != RulesFile {
		t.Fatal("incomplete promotion after restart")
	}
	if got := restarted.Exceptions(); !reflect.DeepEqual(got, m.Exceptions()) {
		t.Fatal("recovery changed console exceptions", got)
	}
	if _, err := os.Stat(filepath.Join(m.Dir(), promotionFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("transaction file left on disk", err)
	}
}

func TestPromotionKeepsDiskLoadFailure(t *testing.T) {
	m := promotionManager(t, map[string][]byte{RulesFile: doc("{id: email, override: true, action: observe}")})
	if err := os.WriteFile(filepath.Join(m.Dir(), "broken.yaml"), []byte("rules: ["), 0600); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(); err == nil {
		t.Fatal("broken layer accepted")
	}
	if err := m.Promote("team.yaml", nil, Audit{}); err != nil {
		t.Fatal(err)
	}
	if p := m.Status().Error; p == nil || p.File != "broken.yaml" {
		t.Fatal("disk failure cleared", p)
	}
}

func TestPromotionReviewIncludesConsoleChanges(t *testing.T) {
	base := "{ id : email,  override : true, action : observe }"
	phone := "{id: phone_international, override: true, action: observe}"
	m := promotionManager(t, map[string][]byte{"team.yaml": doc(base, phone), RulesFile: doc(base)})
	first, err := m.PromotionPatch("team.yaml", nil)
	if err != nil || first.Patch != "" {
		t.Fatalf("redundant patch = %q, %v", first.Patch, err)
	}
	if err = os.WriteFile(filepath.Join(m.Dir(), RulesFile), doc(base, phone), 0600); err != nil {
		t.Fatal(err)
	}
	if err = m.Reload(); err != nil {
		t.Fatal(err)
	}
	if err = m.Promote("team.yaml", nil, Audit{}, first.ETag); !errors.Is(err, ErrPromotionPreview) {
		t.Fatal("stale selection accepted", err)
	}
	second, err := m.PromotionPatch("team.yaml", nil)
	if err != nil || second.Patch != "" || second.ETag == first.ETag {
		t.Fatal(second, err)
	}
	if err = m.Promote("team.yaml", nil, Audit{}, second.ETag); err != nil {
		t.Fatal(err)
	}
}

func TestPromotionPreservesNewRuleOrder(t *testing.T) {
	first := strings.Replace(added, "local-foo", "first", 1)
	second := strings.Replace(added, "local-foo", "second", 1)
	m := promotionManager(t, map[string][]byte{RulesFile: doc(first, second)})
	before := m.Snapshot()
	if err := m.Promote("team.yaml", []rules.RuleID{"second"}, Audit{}); !errors.Is(err, ErrPromotionConflict) || !strings.Contains(err.Error(), RulesFile) {
		t.Fatal("accepted precedence change", err)
	}
	// The API selection order must not become detection precedence.
	if err := m.Promote("team.yaml", []rules.RuleID{"second", "first"}, Audit{}); err != nil {
		t.Fatal(err)
	}
	if before.Revision != m.Snapshot().Revision {
		t.Fatal("selection changed precedence")
	}
}

func TestPromotionRecoveryRespectsManualEdit(t *testing.T) {
	m := promotionManager(t, map[string][]byte{RulesFile: doc("{id: email, override: true, action: observe}")})
	p, err := m.preparePromotion(m.Snapshot(), "team.yaml", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.rememberPromotion("team.yaml", m.Snapshot(), p, Audit{}); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(m.Dir(), "team.yaml"), p.after, 0600); err != nil {
		t.Fatal(err)
	}
	edited := doc("{id: email, override: true, action: disabled}")
	path := filepath.Join(m.Dir(), RulesFile)
	if err = os.WriteFile(path, edited, 0600); err != nil {
		t.Fatal(err)
	}
	if err = m.Reload(); err != nil {
		t.Fatal(err)
	}
	rule, ok := m.Snapshot().Rule("email")
	if !ok || rule.Action != rules.Disabled {
		t.Fatal("replayed over a manual edit")
	}
	if raw, err := os.ReadFile(path); err != nil || string(raw) != string(edited) {
		t.Fatal("edited console lost", err)
	}
}

func TestPromotionChecksInstalledTargetBeforeConsoleCleanup(t *testing.T) {
	m := promotionManager(t, map[string][]byte{RulesFile: doc(added)})
	before := m.Snapshot()
	p, err := m.preparePromotion(before, "team.yaml", nil)
	if err != nil {
		t.Fatal(err)
	}
	// A checkout races the cleanup after the first rename.
	if err = os.WriteFile(filepath.Join(m.Dir(), "team.yaml"), doc("{id: email, override: true, action: observe}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = m.finishPromotionFiles(p.next, "team.yaml", digest(p.after)); !errors.Is(err, ErrTargetChanged) {
		t.Fatal(err)
	}
	if err = checkFileHash(filepath.Join(m.Dir(), RulesFile), before.in.files[rulesPrefix+RulesFile], ErrConsoleChanged); err != nil {
		t.Fatal("lost console entry", err)
	}
}

func TestPromoteIntoProjectDefinition(t *testing.T) {
	m := promotionManager(t, map[string][]byte{"local.yaml": doc(added), RulesFile: doc("{id: local-foo, override: true, action: observe}")})
	before := m.Snapshot()
	if err := m.Promote("local.yaml", nil, Audit{}); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(); err != nil || m.Snapshot().Revision != before.Revision || m.Snapshot().Sources["local-foo"].File != "local.yaml" {
		t.Fatal("full project definition lost", err)
	}
}

func TestPromoteRulesPreservesProjectAndConsoleExceptions(t *testing.T) {
	const target = "project.yaml"
	// Exception-only files are valid promotion targets. Both layers keep their
	// original exclusions, including whitespace in manually written notes.
	project := []byte("version: 2\nexceptions:\n  - value: project-demo\n    note: |-\n\n      public\n")
	console := append(doc(added), []byte("exceptions: [{pattern: '^CONSOLE', types: [asset_id]}]\n")...)
	m := promotionManager(t, map[string][]byte{target: project, RulesFile: console})
	entries, revision := m.Exceptions(), m.Snapshot().Revision
	preview, err := m.PromotionPatch(target, nil)
	if err != nil || !strings.Contains(preview.Patch, "local-foo") || strings.Contains(preview.Patch, "CONSOLE") {
		t.Fatal(preview.Patch, err)
	}
	if err := m.Promote(target, nil, Audit{}, preview.ETag); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(m.Exceptions(), entries) || m.Snapshot().Revision != revision ||
		m.Snapshot().Sources["local-foo"].File != target {
		t.Fatal("promotion changed exceptions, ownership or effective rules")
	}
	if _, err := m.PromotionPatch(target, nil); !errors.Is(err, ErrNotConsole) {
		t.Fatal("remaining exceptions were offered for rule promotion", err)
	}
}
