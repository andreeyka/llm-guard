package rulesmgr

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine/domain"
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
	writeRules(t, dir, RulesFile, doc("{id: email, override: true, min_length: 8, scope: {paths: ['/input/**']}}"))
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
	if err != nil || !strings.Contains(src.YAML, "action: observe") || !strings.Contains(src.Patch, "min_length: 8") || !strings.Contains(src.Patch, "/input/**") || strings.Contains(src.Patch, "action:") {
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

func TestTemporarySwitchRestoresConsoleAction(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		permanent, renew, changeBase bool
		want                         domain.RuleAction
		wantPatch                    bool
	}{
		{"permanent then temporary", true, false, false, domain.Observe, true},
		{"renew with permanent", true, true, false, domain.Observe, true},
		{"renew without permanent", false, true, false, domain.Enforce, false},
		{"restored action now inherited", true, true, true, domain.Observe, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			m, err := New(dir, false)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			m.now = func() time.Time { return now }
			if tc.permanent {
				if err := m.SetAction("email", domain.Observe); err != nil {
					t.Fatal(err)
				}
			}
			ids := []domain.RuleID{"email"}
			if err := m.SetActionsFor(ids, domain.Disabled, time.Hour, Audit{}); err != nil {
				t.Fatal(err)
			}
			due := now.Add(time.Hour)
			if tc.renew {
				if err := m.SetActionsFor(ids, domain.Observe, 2*time.Hour, Audit{}); err != nil {
					t.Fatal(err)
				}
				due = now.Add(2 * time.Hour)
			}
			if tc.changeBase {
				writeRules(t, dir, "local.yaml", doc("{id: email, override: true, action: observe}"))
			}
			if err := m.Reload(); err != nil {
				t.Fatal(err)
			}
			if !m.Snapshot().Expires["email"].Equal(due) {
				t.Fatal(m.Snapshot().Expires)
			}
			now = due
			if err := m.expire(); err != nil {
				t.Fatal(err)
			}
			r, _ := m.Snapshot().Rule("email")
			src, err := m.Source("email")
			if err != nil || r.Action != tc.want || src.Console != tc.wantPatch || strings.Contains(src.Patch, "restore_action") {
				t.Fatalf("action %s, patch %q, error %v", r.Action, src.Patch, err)
			}
		})
	}
}

func TestExpiryFailureIndependentOfDiskAlert(t *testing.T) {
	dir := t.TempDir()
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	m.now = func() time.Time { return now }
	if err := m.SetActionsFor([]domain.RuleID{"email"}, domain.Disabled, time.Minute, Audit{}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, RulesFile))
	if err != nil {
		t.Fatal(err)
	}
	var alerts []*Problem
	m.OnReloadProblem(func(p *Problem) { alerts = append(alerts, p) })
	writeRules(t, dir, "bad.yaml", doc("{id: email, override: true, bogus: field}"))
	if err := m.Reload(); err == nil {
		t.Fatal("expected disk error")
	}
	failed := m.status.failedFiles
	status := m.Status()
	writeRules(t, dir, RulesFile, append([]byte("# edited\n"), raw...))
	now = now.Add(time.Minute)
	var log bytes.Buffer
	logger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(logger)
	for range 2 {
		if err := m.expire(); !errors.Is(err, ErrConsoleChanged) {
			t.Fatal(err)
		}
		got := m.Status()
		if got.Expiry == nil || got.Expiry.Kind != "console_changed" || got.Expiry.File != RulesFile {
			t.Fatal("missing expiry problem", got)
		}
		if got.Error == nil || *got.Error != *status.Error || got.AttemptBy != status.AttemptBy || got.AttemptAt != status.AttemptAt || m.status.failedFiles != failed {
			t.Fatal("expiry replaced disk failure", got)
		}
	}
	if n := strings.Count(log.String(), "temporary rule switches could not expire"); n != 1 {
		t.Fatalf("logged %d times: %s", n, log.String())
	}
	writeRules(t, dir, RulesFile, raw)
	if err := m.expire(); err != nil {
		t.Fatal(err)
	}
	if s := m.Status(); s.Expiry != nil || s.Error == nil || *s.Error != *status.Error || s.LoadedBy != TriggerExpiry || len(alerts) != 1 || alerts[0] == nil {
		t.Fatal(s, alerts)
	}
	if m.status.failedFiles.layers != failed.layers || m.status.failedFiles.console != "" {
		t.Fatal(m.status.failedFiles)
	}
	if err := os.Remove(filepath.Join(dir, "bad.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(); err != nil || len(alerts) != 2 || alerts[1] != nil {
		t.Fatal(err, alerts)
	}
}

func TestRetryExpiryDuringReload(t *testing.T) {
	dir := t.TempDir()
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	before := m.Snapshot()
	var alerts []*Problem
	m.OnReloadProblem(func(p *Problem) { alerts = append(alerts, p) })
	// Start with a disk failure, then fix the file but encounter an expired
	// switch whose restored rule cannot compile.
	writeRules(t, dir, "local.yaml", doc("{id: email, override: true, bogus: field}"))
	if err := m.Reload(); err == nil {
		t.Fatal("expected disk error")
	}
	writeRules(t, dir, "local.yaml", doc(strings.Replace(added, "FOO[0-9]+", "FOO[", 1)))
	writeRules(t, dir, RulesFile, doc("{id: local-foo, override: true, action: disabled, expires: 2000-01-01T00:00:00Z}"))
	if err := m.Reload(); err == nil {
		t.Fatal("expected expiry error")
	}
	if s := m.Status(); s.Expiry == nil || s.Error == nil || m.Snapshot() != before || len(alerts) != 1 {
		t.Fatal(s, alerts)
	}
	files, err := m.scan()
	if err != nil || m.status.expiryFiles != fingerprint(files) || m.status.expiryFiles == m.status.failedFiles {
		t.Fatal("watcher must distinguish the pending expiry from the earlier disk error", err)
	}
	writeRules(t, dir, "local.yaml", doc(added))
	if err := m.expire(); err != nil {
		t.Fatal(err)
	}
	if s := m.Status(); s.Expiry != nil || s.Error != nil || s.LoadedBy != TriggerExpiry || m.status.expiryFiles != (fileFingerprint{}) || len(alerts) != 2 || alerts[1] != nil {
		t.Fatal(s, alerts)
	}
	if r, ok := m.Snapshot().Rule("local-foo"); !ok || r.Action != domain.Enforce {
		t.Fatal(r)
	}
}

func TestPendingReloadAllowsRunningRuleToExpire(t *testing.T) {
	dir := t.TempDir()
	writeRules(t, dir, "local.yaml", doc(added))
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	m.now = func() time.Time { return now }
	if err := m.SetActionsFor([]domain.RuleID{"local-foo"}, domain.Disabled, time.Minute, Audit{}); err != nil {
		t.Fatal(err)
	}
	writeRules(t, dir, "local.yaml", doc(strings.Replace(added, "FOO[0-9]+", "FOO[", 1)))
	now = now.Add(time.Minute)
	if err := m.Reload(); err == nil {
		t.Fatal("expected failure compiling expiry against changed layer")
	}
	// The disk rule is broken. The running rule can still be restored.
	_ = m.expire()
	if r, _ := m.Snapshot().Rule("local-foo"); r.Action != domain.Enforce || r.Pattern != "FOO[0-9]+" {
		t.Fatal(r)
	}
	if _, err := os.Stat(filepath.Join(dir, RulesFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if s := m.Status(); s.Expiry != nil || s.Error == nil {
		t.Fatal(s)
	}
}
