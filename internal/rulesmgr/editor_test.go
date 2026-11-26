package rulesmgr

import (
	"context"
	"errors"
	"llm-guard/internal/catalog"
	"llm-guard/internal/domain"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const inventory = `{"id":"inventory","origin":"custom","category":"PII","action":"enforce","pattern":"INV-[0-9]{4,}",
  "layout":{"value":"$match","parts":[{"hide":{"capture":"$value","type":"asset_id"}}]}}`

func findings(t *testing.T, d *Draft, text string) []domain.Finding {
	t.Helper()
	res, err := d.Engine.Detect(context.Background(), text)
	if err != nil {
		t.Fatal(err)
	}
	return res.Findings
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
	if err != nil || !src.Builtin || src.BuiltinYAML == "" || !src.Editable || src.Console {
		t.Fatalf("%+v %v", src, err)
	}
	edited := strings.Replace(src.BuiltinYAML, "min_length: 6", "min_length: 8", 1)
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
	raw, _ := os.ReadFile(filepath.Join(dir, RulesFile))
	if !strings.Contains(string(raw), "override: true") {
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

func TestEditorLeavesOtherLayersAlone(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "local.yaml"), doc("{id: email, override: true, action: disabled}"), 0600); err != nil {
		t.Fatal(err)
	}
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	src, err := m.Source("email")
	if err != nil || src.Editable || src.File != "local.yaml" {
		t.Fatalf("%+v %v", src, err)
	}
	if _, err = m.SaveRule([]byte(src.YAML), "email"); !errors.Is(err, ErrNotEditable) {
		t.Fatal(err)
	}
}

func TestEditorErrorsNameTheField(t *testing.T) {
	m, err := New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	for source, field := range map[string]string{
		strings.Replace(inventory, `"INV-[0-9]{4,}"`, `"INV-[0-9"`, 1):        "pattern",
		strings.Replace(inventory, `"asset_id"`, `"secret"`, 1):               "layout.parts[0].hide.type",
		strings.Replace(inventory, `"origin":"custom"`, `"origin":"mine"`, 1): "origin",
		strings.Replace(inventory, `"action"`, `"actoin"`, 1):                 "actoin",
		strings.Replace(inventory, `"$value"`, `"nope"`, 1):                   "layout.parts[0].hide.capture",
	} {
		_, err := m.Draft([]byte(source), "")
		var ce *catalog.ConfigError
		if !errors.As(err, &ce) || ce.Field != field {
			t.Errorf("%s: %v, want field %s", source, err, field)
		}
	}
}
