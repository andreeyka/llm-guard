package history

import (
	"context"
	"errors"

	"github.com/andreeyka/llm-guard/console/store"
	"github.com/andreeyka/llm-guard/engine"
)

// Report rotation before the engine redacts storage errors to CodeHistory.
func withRotationReport(s engine.StateStore, report func(string)) engine.StateStore {
	return &historyRotationStore{StateStore: s, report: func() { report("history_key_rotation_required") }}
}

type historyRotationStore struct {
	engine.StateStore
	report func()
}

func (s *historyRotationStore) Publish(ctx context.Context, scope engine.Scope, id string, snapshot engine.StateSnapshot) error {
	return s.check(s.StateStore.Publish(ctx, scope, id, snapshot))
}

func (s *historyRotationStore) Renew(ctx context.Context, scope engine.Scope, parent, completed string, snapshot engine.StateSnapshot) error {
	return s.check(s.StateStore.Renew(ctx, scope, parent, completed, snapshot))
}

func (s *historyRotationStore) check(err error) error {
	if errors.Is(err, store.ErrRotationRequired) {
		s.report()
	}
	return err
}
