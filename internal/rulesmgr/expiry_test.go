package rulesmgr

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"llm-guard/internal/domain"
)

func writeRules(t *testing.T, dir, file string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, file), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestExpireTemporarySwitchesTogether(t *testing.T) {
	dir := t.TempDir()
	local := doc("{id: email, override: true, action: observe}")
	writeRules(t, dir, "local.yaml", local)
	writeRules(t, dir, RulesFile, doc("{id: email, override: true, min_length: 8}"))
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	m.now = func() time.Time { return now }
	var changes []Change
	m.OnChange(func(c Change) { changes = append(changes, c) })
	ids := []domain.RuleID{"email", "phone_international"}
	audit := Audit{Actor: "alice", Reason: "investigation", Remote: "127.0.0.1"}
	if err = m.SetActionsFor(ids, domain.Disabled, time.Hour, audit); err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 || changes[0].Audit != audit {
		t.Fatal(changes)
	}
	deadline := now.Add(time.Hour)
	for _, id := range ids {
		if !m.Snapshot().Expires[id].Equal(deadline) {
			t.Fatal(m.Snapshot().Expires)
		}
	}
	if err = m.Reload(); err != nil {
		t.Fatal(err)
	}
	before := m.Snapshot()
	now = deadline.Add(-time.Nanosecond)
	if err = m.expire(); err != nil || m.Snapshot() != before {
		t.Fatal("early expiry", err)
	}
	now = deadline
	if err = m.expire(); err != nil {
		t.Fatal(err)
	}
	last := changes[len(changes)-1]
	if len(changes) != 3 || last.Trigger != TriggerExpiry || last.Audit != (Audit{Reason: "срок переключения истёк"}) || last.Previous != before || len(last.Next.Expires) != 0 {
		t.Fatal(last)
	}
	src, err := m.Source("email")
	if err != nil || !strings.Contains(src.YAML, "action: observe") || !strings.Contains(src.Patch, "min_length: 8") || strings.Contains(src.Patch, "action:") {
		t.Fatal(src, err)
	}
	if src, err = m.Source("phone_international"); err != nil || src.Console {
		t.Fatal(src, err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "local.yaml"))
	if err != nil || string(raw) != string(local) {
		t.Fatal(string(raw), err)
	}
}

func TestTemporarySwitchConflictAndReplacement(t *testing.T) {
	dir := t.TempDir()
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	m.now = func() time.Time { return now }
	ids := []domain.RuleID{"email"}
	for _, d := range []time.Duration{-1, time.Second, 31 * 24 * time.Hour} {
		if err = m.SetActionsFor(ids, domain.Disabled, d, Audit{}); err == nil {
			t.Fatal("accepted", d)
		}
	}
	if err = m.SetActionsFor(ids, domain.Enforce, time.Minute, Audit{}); err == nil {
		t.Fatal("accepted timed enforce")
	}
	if err = m.SetActionsFor(ids, domain.Observe, time.Minute, Audit{}); err != nil {
		t.Fatal(err)
	}
	before := m.Snapshot()
	override := doc("{id: email, override: true, action: disabled}")
	writeRules(t, dir, RulesFile, override)
	now = now.Add(time.Minute)
	if err = m.expire(); !errors.Is(err, ErrConsoleChanged) || m.Snapshot() != before {
		t.Fatal("lost conflict", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, RulesFile))
	if err != nil || string(raw) != string(override) {
		t.Fatal(string(raw), err)
	}
	if err = m.Reload(); err != nil {
		t.Fatal(err)
	}
	if err = m.SetActionsFor(ids, domain.Observe, time.Minute, Audit{}); err != nil {
		t.Fatal(err)
	}
	source, err := m.Source("email")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.SaveRule([]byte(source.YAML), "email"); err != nil || len(m.Snapshot().Expires) != 0 {
		t.Fatal("editor retained expiry", err)
	}
	if err = m.SetActionsFor(ids, domain.Observe, time.Minute, Audit{}); err != nil {
		t.Fatal(err)
	}
	if err = m.SetAction("email", domain.Observe); err != nil || len(m.Snapshot().Expires) != 0 {
		t.Fatal("permanent switch retained expiry", err)
	}
}

func TestExpiredDuringDowntime(t *testing.T) {
	dir := t.TempDir()
	expired := doc("{id: email, override: true, action: disabled, expires: 2000-01-01T00:00:00Z}", "{id: missing, override: true, action: observe, expires: 2000-01-01T00:00:00Z}")
	writeRules(t, dir, RulesFile, expired)
	if _, err := Check(dir, false, t.TempDir(), false); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(filepath.Join(dir, RulesFile)); err != nil || string(raw) != string(expired) {
		t.Fatal(string(raw), err)
	}
	var changes []Change
	m, err := NewWithEndpoints(dir, false, t.TempDir(), false, func(c Change) { changes = append(changes, c) })
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 2 || changes[0].Trigger != TriggerStartup || changes[1].Trigger != TriggerExpiry || changes[1].Previous != changes[0].Next || changes[1].Next != m.Snapshot() {
		t.Fatal(changes)
	}
	if !strings.Contains(m.Snapshot().RuleYAML["email"], "action: enforce") || len(m.Snapshot().Orphans) != 0 {
		t.Fatal(m.Status())
	}
	if _, err = os.Stat(filepath.Join(dir, RulesFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestValidateExpires(t *testing.T) {
	dir := t.TempDir()
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	before := m.Snapshot()
	for _, entry := range []string{
		"{id: missing, override: true, action: disabled, expires: tomorrow}",
		"{id: email, override: true, action: enforce, expires: 2000-01-01T00:00:00Z}",
		"{id: email, override: true, expires: 2000-01-01T00:00:00Z}",
	} {
		raw := doc(entry)
		writeRules(t, dir, RulesFile, raw)
		if err = m.Reload(); err == nil || m.Snapshot() != before {
			t.Fatal("accepted", entry)
		}
		got, err := os.ReadFile(filepath.Join(dir, RulesFile))
		if err != nil || string(got) != string(raw) {
			t.Fatal(string(got), err)
		}
	}
	writeRules(t, dir, RulesFile, doc("{id: email, override: true, action: disabled, expires: 2000-01-01T00:00:00Z}"))
	writeRules(t, dir, "project.yaml", doc("{id: phone_international, override: true, action: observe, expires: 2000-01-01T00:00:00Z}"))
	if err = m.Reload(); err == nil || Describe(err).Field != "expires" || m.Snapshot() != before {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(filepath.Join(dir, RulesFile)); err != nil || !strings.Contains(string(raw), "expires") {
		t.Fatal(string(raw), err)
	}
}

func TestConsoleCreatedTemporarySwitch(t *testing.T) {
	dir := t.TempDir()
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.SaveRule([]byte(strings.Replace(inventory, "enforce", "observe", 1)), ""); err != nil {
		t.Fatal(err)
	}
	ids := []domain.RuleID{"inventory"}
	if err = m.SetActionsFor(ids, domain.Disabled, time.Hour, Audit{}); err != nil {
		t.Fatal(err)
	}
	if err = m.SetActionsFor(ids, domain.Disabled, time.Hour*2, Audit{}); err != nil {
		t.Fatal(err)
	}
	m, err = New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	deadline := m.Snapshot().Expires["inventory"]
	m.now = func() time.Time { return deadline }
	if err = m.expire(); err != nil {
		t.Fatal(err)
	}
	if r, ok := m.Snapshot().Rule("inventory"); !ok || r.Action != domain.Observe {
		t.Fatal(r)
	}
}

func TestExpiryCompilationFailureKeepsTheWholeBatch(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2099, 1, 2, 0, 0, 0, 0, time.UTC)
	raw := doc(
		"{id: email, override: true, action: disabled, expires: 2099-01-02T00:00:00Z}",
		"{id: local-foo, override: true, action: disabled, expires: 2099-01-02T00:00:00Z}",
	)
	// This regex only fails compilation once the action returns to enforce.
	writeRules(t, dir, "local.yaml", doc(strings.Replace(added, "FOO[0-9]+", "FOO[", 1)))
	writeRules(t, dir, RulesFile, raw)
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	m.now = func() time.Time { return now }
	before := m.Snapshot()
	for _, expire := range []func() error{m.expire, m.Reload} {
		if err := expire(); err == nil || m.Snapshot() != before {
			t.Fatal("published a partial batch", err)
		}
		if got, err := os.ReadFile(filepath.Join(dir, RulesFile)); err != nil || string(got) != string(raw) {
			t.Fatal(string(got), err)
		}
	}
}
