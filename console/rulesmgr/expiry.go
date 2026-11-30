package rulesmgr

import (
	"errors"
	"log/slog"
	"slices"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/andreeyka/llm-guard/engine/domain"
)

// field indexes the value of a top-level YAML key, or returns -1.
func field(n *yaml.Node, key string) int {
	for i := 0; i < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return i + 1
		}
	}
	return -1
}

func setString(n *yaml.Node, key, value string) {
	if i := field(n, key); i >= 0 {
		n.Content[i] = scalar("!!str", value)
	} else {
		n.Content = append(n.Content, scalar("!!str", key), scalar("!!str", value))
	}
}

func dropField(n *yaml.Node, key string) {
	if i := field(n, key); i >= 0 {
		n.Content = slices.Delete(n.Content, i-1, i+1)
	}
}

func (d *consoleDoc) setTimedAction(snap *Snapshot, id domain.RuleID, action domain.RuleAction, deadline time.Time) error {
	if _, ok := snap.Rule(id); !ok {
		return ErrUnknownRule
	}
	i := d.find(id)
	if i < 0 {
		if err := d.keepAction(id, action); err != nil {
			return err
		}
		i = d.find(id)
	} else {
		entry := d.entries[i]
		// A renewal keeps the original restore target, including inheritance.
		if a := field(entry, "action"); a >= 0 && field(entry, "expires") < 0 {
			setString(entry, "restore_action", entry.Content[a].Value)
		}
	}
	entry := d.entries[i]
	setString(entry, "action", string(action))
	setString(entry, "expires", deadline.Format(time.RFC3339Nano))
	return nil
}

// expiredSnapshot compiles all due changes together against the loaded layers.
// It returns the same snapshot if nothing is due.
func (m *Manager) expiredSnapshot(snap *Snapshot) (*Snapshot, error) {
	now := m.now()
	var doc *consoleDoc
	for id, deadline := range snap.Expires {
		if now.Before(deadline) {
			continue
		}
		if doc == nil {
			var err error
			doc, err = m.consoleOf(snap)
			if err != nil {
				return nil, err
			}
		}
		entry := doc.entries[doc.find(id)]
		dropField(entry, "expires")
		dropField(entry, "action")
		if i := field(entry, "restore_action"); i >= 0 {
			restore := entry.Content[i].Value
			dropField(entry, "restore_action")
			if base, ok := snap.Base(id); !ok || string(base.Action) != restore {
				setString(entry, "action", restore)
			}
		}
		if _, override := entryInfo(entry); override && len(entry.Content) == 4 {
			doc.remove(id) // Only id and override remain.
		}
	}
	if doc == nil {
		return snap, nil
	}
	return m.rebuild(snap, doc)
}

func expiryChange(before, after *Snapshot) Change {
	return Change{Trigger: TriggerExpiry, Previous: before, Next: after, Audit: Audit{Reason: "срок переключения истёк"}}
}

func (m *Manager) expire() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	before := m.Snapshot()
	after, err := m.expiredSnapshot(before)
	if err == nil && before != after && !m.readOnly {
		err = m.writeConsole(after)
	}
	if err == nil && before != after {
		err = m.publish(expiryChange(before, after))
		if err != nil && !m.readOnly {
			err = errors.Join(err, m.restoreConsole(before, after))
		}
	}
	if m.retryExpiryReload != "" {
		// Retry the disk candidate independently: it must not hold running rules
		// in their temporary modes after a safe console write becomes possible.
		if reloadErr := m.reloadLocked(m.retryExpiryReload, Audit{}); reloadErr != nil {
			if m.retryExpiryReload == "" { // The retry failed while reading the disk layers.
				m.setExpiryError(err, nil)
			}
			return reloadErr
		}
		return nil
	}
	m.setExpiryError(err, nil)
	return err
}

// A repeated failure stays visible through retries without flooding the log.
func (m *Manager) setExpiryError(err error, files map[string]string) {
	m.statusMu.Lock()
	previous := m.status.expiryErr
	m.status.expiryErr = err
	m.status.expiryFiles = fileFingerprint{}
	if files != nil {
		m.status.expiryFiles = fingerprint(files)
	}
	m.statusMu.Unlock()
	if err != nil && (previous == nil || previous.Error() != err.Error()) {
		slog.Warn("temporary rule switches could not expire", "error", err)
	}
}

// RunExpiry restores temporary switches every thirty seconds until stop closes.
func (m *Manager) RunExpiry(stop <-chan struct{}) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			_ = m.expire()
		}
	}
}
