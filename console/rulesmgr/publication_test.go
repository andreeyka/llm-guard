package rulesmgr

import (
	"errors"
	"github.com/andreeyka/llm-guard/engine/rules"
	"testing"
	"time"
)

func TestPublicationFailureRollsBackConsole(t *testing.T) {
	dir := t.TempDir()
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	before := m.Snapshot()
	rejected := errors.New("engine reload failed")
	var observed Change
	m.OnChange(func(c Change) { observed = c })
	m.SetPublisher(func(c Change) (func() error, error) {
		if m.Snapshot() != before {
			t.Fatal("published before engine accepted")
		}
		return nil, rejected
	})
	_, err = m.SaveRule([]byte(inventory), "")
	if !errors.Is(err, rejected) || m.Snapshot() != before || observed.Failure != rejected {
		t.Fatal(err, observed.Failure)
	}
	disk, err := New(dir, false)
	if err != nil || disk.Snapshot().Revision != before.Revision {
		t.Fatal("failed edit persisted", err)
	}
	m.SetPublisher(func(Change) (func() error, error) { return nil, nil })
	if _, err = m.SaveRule([]byte(inventory), ""); err != nil {
		t.Fatal(err)
	}
	if observed.Failure != nil || m.Snapshot() == before {
		t.Fatal("successful retry failed")
	}
}

func TestRejectedExpiryCanRetry(t *testing.T) {
	m, err := New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	m.now = func() time.Time { return now }
	if err = m.SetActionsFor([]rules.RuleID{"email"}, rules.Disabled, time.Hour, Audit{}); err != nil {
		t.Fatal(err)
	}
	before := m.Snapshot()
	rejected := errors.New("reload failed")
	m.SetPublisher(func(Change) (func() error, error) { return nil, rejected })
	now = now.Add(2 * time.Hour)
	if err = m.expire(); !errors.Is(err, rejected) || m.Snapshot() != before {
		t.Fatal(err)
	}
	m.SetPublisher(func(Change) (func() error, error) { return nil, nil })
	if err = m.expire(); err != nil || len(m.Snapshot().Expires) != 0 {
		t.Fatal("expiry retry failed", err)
	}
}
