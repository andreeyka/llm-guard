package rulesmgr

import (
	"errors"
	"github.com/andreeyka/llm-guard/engine/rules"
	"strings"
	"testing"
	"time"
)

func TestDeleteRuleAtVersionChecksUnderLock(t *testing.T) {
	m, err := New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.SaveRule([]byte(inventory), ""); err != nil {
		t.Fatal(err)
	}
	old := m.Snapshot().Versions["inventory"]
	type versionDeleter interface {
		DeleteRuleAtVersion(rules.RuleID, string, Audit) error
	}
	d, ok := any(m).(versionDeleter)
	if !ok {
		t.Fatal("versioned deletion is unavailable")
	}
	m.mu.Lock()
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() { close(started); done <- d.DeleteRuleAtVersion("inventory", old, Audit{}) }()
	<-started
	draft, err := m.draft([]byte(strings.Replace(inventory, "INV-", "ASSET-", 1)), "inventory", old)
	if err == nil {
		err = m.commit(draft.previous, draft.next, Audit{})
	}
	m.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err = <-done; !errors.Is(err, ErrRuleChanged) {
		t.Fatal("deleted changed rule", err)
	}
	if _, ok := m.Snapshot().Rule("inventory"); !ok {
		t.Fatal("rule removed")
	}
	if err = d.DeleteRuleAtVersion("inventory", m.Snapshot().Versions["inventory"], Audit{}); err != nil {
		t.Fatal(err)
	}
}

func TestManagerDraftConcurrentWithSave(t *testing.T) {
	m, err := New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	// An in-progress save owns mu. A preview must use its immutable snapshot
	// without waiting for disk publication.
	m.mu.Lock()
	done := make(chan error, 1)
	go func() { _, err := m.Draft([]byte(inventory), ""); done <- err }()
	select {
	case err := <-done:
		m.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		m.mu.Unlock()
		<-done
		t.Fatal("draft blocked on writer lock")
	}
	done = make(chan error, 1)
	go func() {
		for i := 0; i < 8; i++ {
			if _, err := m.Draft([]byte(inventory), ""); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for i := 0; i < 8; i++ {
		if err := m.SetActionsFor([]rules.RuleID{"email"}, rules.Observe, 0, Audit{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
