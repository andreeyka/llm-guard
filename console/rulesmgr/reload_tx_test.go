package rulesmgr

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine/rules"
)

func TestPublisherPrepareRejectsBeforeDiskEffects(t *testing.T) {
	m, err := New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	m.now = func() time.Time { return now }
	if err = m.SetActionsFor([]rules.RuleID{"email"}, rules.Disabled, time.Hour, Audit{}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(m.Dir(), RulesFile)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rejected := errors.New("reject")
	m.SetPublisher(func(Change) (func() error, error) { return nil, rejected })
	now = now.Add(2 * time.Hour)
	if err = m.Reload(); !errors.Is(err, rejected) {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(before) {
		t.Error("publisher refusal changed console file")
	}
	m.SetPublisher(nil)
	if err = m.expire(); err != nil {
		t.Fatalf("expiry retry: %v", err)
	}
}

func txFixture(t *testing.T) (*Manager, []byte, []byte) {
	t.Helper()
	m, err := New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	m.now = func() time.Time { return now }
	if err = m.SetActionsFor([]rules.RuleID{"email"}, rules.Disabled, time.Hour, Audit{}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(m.Dir(), RulesFile))
	if err != nil {
		t.Fatal(err)
	}
	legacy := []byte(`{"version":1,"actions":{"github_token":"disabled"}}`)
	if err = os.WriteFile(filepath.Join(m.Dir(), ActionsFile), legacy, 0600); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Hour)
	return m, raw, legacy
}

func TestReloadTxCloseWithoutCommitLeavesNoTrace(t *testing.T) {
	m, raw, legacy := txFixture(t)
	snap, st := m.Snapshot(), m.Status()
	calls := 0
	m.OnChange(func(Change) { calls++ })
	tx := m.BeginReload(TriggerSignal)
	if err := tx.Stage(); err != nil {
		tx.Close()
		t.Fatal(err)
	}
	tx.Close()
	tx.Close()
	if m.Snapshot() != snap || !reflect.DeepEqual(m.Status(), st) || calls != 0 {
		t.Error("aborted transaction left publication trace")
	}
	for name, want := range map[string][]byte{RulesFile: raw, ActionsFile: legacy} {
		got, err := os.ReadFile(filepath.Join(m.Dir(), name))
		if err != nil || string(got) != string(want) {
			t.Errorf("%s not restored: %v", name, err)
		}
	}
	if tx.Stage() == nil || tx.Commit(nil) == nil {
		t.Error("closed transaction accepted work")
	}
}

func TestReloadTxCommitApplyErrorRollsBack(t *testing.T) {
	m, raw, legacy := txFixture(t)
	snap := m.Snapshot()
	calls := 0
	m.OnChange(func(Change) { calls++ })
	tx := m.BeginReload(TriggerSignal)
	defer tx.Close()
	if err := tx.Stage(); err != nil {
		t.Fatal(err)
	}
	rejected := errors.New("apply failed")
	if err := tx.Commit(func() error { return rejected }); !errors.Is(err, rejected) {
		t.Fatal(err)
	}
	tx.Close()
	if m.Snapshot() != snap || calls != 0 {
		t.Error("failed apply published")
	}
	for name, want := range map[string][]byte{RulesFile: raw, ActionsFile: legacy} {
		got, err := os.ReadFile(filepath.Join(m.Dir(), name))
		if err != nil || string(got) != string(want) {
			t.Errorf("%s not restored: %v", name, err)
		}
	}
}

func TestReloadTxCommitPublishes(t *testing.T) {
	m, _, _ := txFixture(t)
	var triggers []Trigger
	m.OnChange(func(c Change) { triggers = append(triggers, c.Trigger) })
	tx := m.BeginReload(TriggerSignal)
	defer tx.Close()
	next := tx.Snapshot()
	if err := tx.Stage(); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(nil); err != nil {
		t.Fatal(err)
	}
	if m.Snapshot() != next || len(triggers) != 0 {
		t.Fatal("incorrect commit boundary")
	}
	tx.Close()
	if !reflect.DeepEqual(triggers, []Trigger{TriggerSignal, TriggerExpiry}) {
		t.Fatal(triggers)
	}
	st := m.Status()
	if st.Revision != next.Revision || st.Error != nil || st.LoadedBy != TriggerExpiry {
		t.Fatal(st)
	}
	var applied string
	if err := m.ReloadAudited(Audit{Applied: &applied}); err != nil || applied != next.Revision {
		t.Fatalf("applied revision: %s, %v", applied, err)
	}
}

func TestReloadTxStageErrorRestoresItsConsoleWrite(t *testing.T) {
	m, raw, _ := txFixture(t)
	before, status := m.Snapshot(), m.Status()
	calls := 0
	m.OnChange(func(Change) { calls++ })
	tx := m.BeginReload(TriggerSignal)
	defer tx.Close()
	// A legacy-file edit races staging after the console candidate was read.
	external := []byte(`{"version":1,"actions":{}}`)
	if err := os.WriteFile(filepath.Join(m.Dir(), ActionsFile), external, 0600); err != nil {
		t.Fatal(err)
	}
	if err := tx.Stage(); !errors.Is(err, ErrConsoleChanged) {
		t.Fatalf("stage should refuse changed legacy file: %v", err)
	}
	if tx.Commit(nil) == nil {
		t.Fatal("failed stage committed")
	}
	tx.Close()
	after, err := os.ReadFile(filepath.Join(m.Dir(), RulesFile))
	if err != nil || string(after) != string(raw) {
		t.Fatal("stage did not restore its console write", err)
	}
	after, err = os.ReadFile(filepath.Join(m.Dir(), ActionsFile))
	if err != nil || string(after) != string(external) {
		t.Fatal("rollback overwrote an external edit", err)
	}
	st := m.Status()
	if m.Snapshot() != before || st.AttemptAt != status.AttemptAt || st.LoadedAt != status.LoadedAt || st.Error != nil || calls != 0 {
		t.Fatal("failed stage left status or listener effects")
	}
}

func TestReloadTxDiskErrRecordedAfterCommitOnly(t *testing.T) {
	m, err := New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(m.Dir(), "bad.yaml"), []byte("rules: ["), 0600); err != nil {
		t.Fatal(err)
	}
	snap := m.Snapshot()
	for _, commit := range []bool{false, true} {
		tx := m.BeginReload(TriggerSignal)
		if tx.DiskErr() == nil || tx.Snapshot() != snap {
			tx.Close()
			t.Fatal("missing disk failure fallback")
		}
		if commit {
			if err := tx.Stage(); err != nil {
				tx.Close()
				t.Fatal(err)
			}
			if err := tx.Commit(nil); err != nil {
				tx.Close()
				t.Fatal(err)
			}
		}
		tx.Close()
		if (m.Status().Error != nil) != commit {
			t.Fatal("disk error reported before commit")
		}
	}
}

func TestReloadTxSerializesChanges(t *testing.T) {
	m, err := New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	tx := m.BeginReload(TriggerSignal)
	started, done := make(chan struct{}), make(chan error, 2)
	go func() { close(started); done <- m.SetAction("email", rules.Disabled) }()
	<-started
	go func() { done <- m.expire() }()
	select {
	case err := <-done:
		tx.Close()
		t.Fatalf("change escaped lock: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	tx.Close()
	for range 2 {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("change deadlocked")
		}
	}
	r, _ := m.Snapshot().Rule("email")
	if r.Action != rules.Disabled {
		t.Fatal("console edit lost")
	}
}

func TestPrepareDefersStartupListeners(t *testing.T) {
	calls := 0
	m, tx, err := Prepare(Sources{RuleDir: t.TempDir(), OptionalEndpoints: true}, func(Change) { calls++ })
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	if calls != 0 || m.Snapshot() != nil {
		t.Fatal("startup published during prepare")
	}
	if err = tx.Stage(); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(nil); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatal("startup notified during commit")
	}
	tx.Close()
	if calls != 1 || m.Snapshot() == nil {
		t.Fatal("startup missing")
	}
}

func TestReloadTxStageFallbackDefersFailure(t *testing.T) {
	for _, commit := range []bool{false, true} {
		t.Run(map[bool]string{false: "abort", true: "commit"}[commit], func(t *testing.T) {
			m, raw, _ := txFixture(t)
			before := m.Snapshot()
			m.statusMu.Lock()
			status := m.status
			m.statusMu.Unlock()
			calls := 0
			m.OnChange(func(Change) { calls++ })
			tx := m.BeginReload(TriggerSignal)
			defer tx.Close()
			// Force migration failure after the console write. Rollback must
			// restore that write and retain the external legacy-file edit.
			external := []byte(`{"version":1,"actions":{}}`)
			if err := os.WriteFile(filepath.Join(m.Dir(), ActionsFile), external, 0600); err != nil {
				t.Fatal(err)
			}
			if err := tx.Stage(); !errors.Is(err, ErrConsoleChanged) {
				t.Fatal(err)
			}
			if err := tx.Fallback(); err != nil {
				t.Fatal(err)
			}
			// Status itself takes m.mu; inspect the stored status while this
			// transaction owns that lock, without recursively acquiring it.
			m.statusMu.Lock()
			unchanged := reflect.DeepEqual(status, m.status)
			m.statusMu.Unlock()
			if tx.Snapshot() != before || !errors.Is(tx.DiskErr(), ErrConsoleChanged) || !unchanged {
				t.Fatal("fallback changed status or chose the rejected candidate")
			}
			if tx.Fallback() == nil {
				t.Fatal("fallback allowed twice")
			}
			if commit {
				if err := tx.Stage(); err != nil {
					t.Fatal(err)
				}
				if err := tx.Commit(nil); err != nil {
					t.Fatal(err)
				}
			}
			tx.Close()
			if m.Snapshot() != before || calls != 0 {
				t.Fatal("fallback published disk rules")
			}
			if (m.Status().Error != nil) != commit || m.retryExpiryReload != "" {
				t.Fatal("legacy failure attributed to expiry or reported before commit")
			}
			for name, want := range map[string][]byte{RulesFile: raw, ActionsFile: external} {
				got, err := os.ReadFile(filepath.Join(m.Dir(), name))
				if err != nil || string(got) != string(want) {
					t.Fatalf("%s not preserved: %v", name, err)
				}
			}
		})
	}
}

func TestReloadTxFallbackRejectsUnsafeStates(t *testing.T) {
	m, _, _ := txFixture(t)
	tx := m.BeginReload(TriggerSignal)
	defer tx.Close()
	if tx.Fallback() == nil {
		t.Fatal("fallback allowed before stage failure")
	}
	tx.effects = diskEffects{
		stage:    func() error { return errors.New("write failed") },
		rollback: func() error { return errors.New("rollback failed") },
	}
	if tx.Stage() == nil || tx.Fallback() == nil {
		t.Fatal("fallback allowed after failed rollback")
	}
	tx.Close()
	if tx.Fallback() == nil {
		t.Fatal("fallback allowed after close")
	}
}

func TestPublisherLegacyStageFailureIsNotExpiry(t *testing.T) {
	m, raw, _ := txFixture(t)
	m.SetPublisher(func(Change) (func() error, error) {
		// The loaded candidate also contains expiry, but migration is what fails.
		err := os.WriteFile(filepath.Join(m.Dir(), ActionsFile), []byte(`{"version":1,"actions":{}}`), 0600)
		return nil, err
	})
	if err := m.Reload(); !errors.Is(err, ErrConsoleChanged) {
		t.Fatal(err)
	}
	if m.retryExpiryReload != "" || m.Status().Error == nil {
		t.Fatal("legacy stage failure was recorded as an expiry failure")
	}
	after, err := os.ReadFile(filepath.Join(m.Dir(), RulesFile))
	if err != nil || string(after) != string(raw) {
		t.Fatal("console write was not rolled back", err)
	}
}

func TestBeginReloadPanicReleasesLock(t *testing.T) {
	m, err := New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	m.now = func() time.Time { panic("catalog preparation failed") }
	func() {
		defer func() {
			if recover() == nil {
				t.Error("injected panic did not run")
			}
		}()
		tx := m.BeginReload(TriggerSignal)
		tx.Close()
	}()
	if !m.mu.TryLock() {
		m.mu.Unlock() // Release the leaked lock so the negative test can finish.
		t.Fatal("BeginReload leaked the manager lock before returning its handle")
	}
	m.mu.Unlock()
	m.now = time.Now
	if err := m.Reload(); err != nil {
		t.Fatal(err)
	}
}

func TestReloadAndExpiryLogsOmitRuleSecrets(t *testing.T) {
	dir := t.TempDir()
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	prevLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, nil)))
	defer slog.SetDefault(prevLogger)

	// 1. Reload failure with a secret inside an invalid regex pattern.
	const regexSecret = "CANARY_REGEX_SECRET_123"
	brokenRegex := doc(strings.Replace(added, "FOO[0-9]+", "["+regexSecret, 1))
	writeRules(t, dir, "broken.yaml", brokenRegex)
	err = m.Reload()
	if err == nil {
		t.Fatal("expected invalid regex reload error")
	}
	if !strings.Contains(err.Error(), regexSecret) {
		t.Fatalf("expected raw error to carry detail for regression coverage, got: %v", err)
	}
	logs := logBuf.String()
	if strings.Contains(logs, regexSecret) {
		t.Fatalf("reload log leaked regex secret: %s", logs)
	}
	for _, want := range []string{"trigger=signal", "file=broken.yaml", "kind=invalid_regex"} {
		if !strings.Contains(logs, want) {
			t.Fatalf("reload log missing %q: %s", want, logs)
		}
	}

	// 2. Reload failure with a secret inside broken YAML.
	logBuf.Reset()
	const yamlSecret = "CANARY_YAML_SECRET_456"
	writeRules(t, dir, "broken.yaml", []byte("version: 2\nrules:\n  - id: bad-yaml\n    "+yamlSecret+": [unclosed\n"))
	if err = m.Reload(); err == nil {
		t.Fatal("expected invalid YAML reload error")
	}
	logs = logBuf.String()
	if strings.Contains(logs, yamlSecret) {
		t.Fatalf("reload log leaked YAML secret: %s", logs)
	}
	if !strings.Contains(logs, "file=broken.yaml") || !strings.Contains(logs, "trigger=signal") || !strings.Contains(logs, "kind=invalid_yaml") {
		t.Fatalf("reload log missing filename/trigger/kind: %s", logs)
	}

	// 3. Expiry compilation failure with a secret inside an invalid regex pattern.
	if err = os.Remove(filepath.Join(dir, "broken.yaml")); err != nil {
		t.Fatal(err)
	}
	const expirySecret = "CANARY_EXPIRY_SECRET_789"
	now := time.Date(2099, 1, 2, 0, 0, 0, 0, time.UTC)
	writeRules(t, dir, "local.yaml", doc(strings.Replace(added, "FOO[0-9]+", "["+expirySecret, 1)))
	writeRules(t, dir, RulesFile, doc("{id: local-foo, override: true, action: disabled, expires: 2099-01-02T00:00:00Z}"))
	m2, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	m2.now = func() time.Time { return now }
	logBuf.Reset()
	err = m2.expire()
	if err == nil {
		t.Fatal("expected expiry compilation failure")
	}
	if !strings.Contains(err.Error(), expirySecret) {
		t.Fatalf("expected raw expiry error to carry detail for regression coverage, got: %v", err)
	}
	logs = logBuf.String()
	if strings.Contains(logs, expirySecret) {
		t.Fatalf("expiry log leaked regex secret: %s", logs)
	}
	for _, want := range []string{"temporary rule switches could not expire", "file=local.yaml", "kind=invalid_regex"} {
		if !strings.Contains(logs, want) {
			t.Fatalf("expiry log missing %q: %s", want, logs)
		}
	}
}
