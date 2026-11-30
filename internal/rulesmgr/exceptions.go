package rulesmgr

import (
	"errors"
	"slices"

	"gopkg.in/yaml.v3"

	"github.com/andreeyka/llm-guard/engine/catalog"
)

var (
	ErrExceptionExists   = errors.New("exception already exists")
	ErrExceptionNotFound = errors.New("exception is not in the console rules file")
)

// ExceptionEntry includes the ownership of an effective exception.
type ExceptionEntry struct {
	catalog.Exception
	Console bool `json:"console"`
}

// Exceptions lists effective exceptions in layer order from one snapshot.
func (m *Manager) Exceptions() []ExceptionEntry {
	snap := m.Snapshot()
	out := make([]ExceptionEntry, len(snap.catalog.Exceptions))
	for i, e := range snap.catalog.Exceptions {
		e.Types = slices.Clone(e.Types)
		e.Rules = slices.Clone(e.Rules)
		out[i] = ExceptionEntry{Exception: e, Console: i >= len(snap.below.Exceptions)}
	}
	return out
}

func equalException(a, b catalog.Exception) bool {
	return a.Value == b.Value && a.Pattern == b.Pattern && a.Note == b.Note &&
		slices.Equal(a.Types, b.Types) && slices.Equal(a.Rules, b.Rules)
}

// AddException appends to the console layer and publishes the validated catalog.
func (m *Manager) AddException(e catalog.Exception, audit Audit) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	snap := m.Snapshot()
	if slices.ContainsFunc(snap.catalog.Exceptions, func(other catalog.Exception) bool { return equalException(e, other) }) {
		return ErrExceptionExists
	}
	doc, err := m.consoleOf(snap)
	if err != nil {
		return err
	}
	var node yaml.Node
	if err := node.Encode(e); err != nil {
		return err
	}
	doc.exceptions = append(doc.exceptions, &node)
	next, err := m.rebuild(snap, doc)
	if err != nil {
		return err
	}
	return m.commit(snap, next, audit)
}

// RemoveException removes the first exact match owned by the console.
func (m *Manager) RemoveException(e catalog.Exception, audit Audit) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	snap := m.Snapshot()
	console := snap.catalog.Exceptions[len(snap.below.Exceptions):]
	i := slices.IndexFunc(console, func(other catalog.Exception) bool { return equalException(e, other) })
	if i < 0 {
		return ErrExceptionNotFound
	}
	doc, err := m.consoleOf(snap)
	if err != nil {
		return err
	}
	doc.exceptions = slices.Delete(doc.exceptions, i, i+1)
	next, err := m.rebuild(snap, doc)
	if err != nil {
		return err
	}
	return m.commit(snap, next, audit)
}
