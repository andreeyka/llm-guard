package rulesmgr

import (
	"log/slog"
	"slices"
	"time"

	"gopkg.in/yaml.v3"

	"llm-guard/internal/domain"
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
	rule, ok := snap.Rule(id)
	if !ok {
		return ErrUnknownRule
	}
	i := d.find(id)
	if i < 0 {
		if err := d.keepAction(id, action); err != nil {
			return err
		}
		i = d.find(id)
	}
	entry := d.entries[i]
	_, override := entryInfo(entry)
	if !override && field(entry, "restore_action") < 0 {
		setString(entry, "restore_action", string(rule.Action))
	}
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
		if i := field(entry, "restore_action"); i >= 0 {
			setString(entry, "action", entry.Content[i].Value)
			dropField(entry, "restore_action")
		} else {
			dropField(entry, "action")
			if len(entry.Content) == 4 { // id and override are the only keys left
				doc.remove(id)
			}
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
	if err == nil && before == after {
		return nil
	}
	if err == nil && !m.readOnly {
		err = m.writeConsole(after)
	}
	if err != nil {
		m.failed(TriggerExpiry, nil, err)
		return err
	}
	m.publish(expiryChange(before, after))
	return nil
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
			if err := m.expire(); err != nil {
				slog.Warn("temporary rule switches could not expire", "error", err)
			}
		}
	}
}
