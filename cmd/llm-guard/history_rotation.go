package main

import (
	"context"
	"errors"
	"log/slog"
	"sync"

	"github.com/andreeyka/llm-guard/console/store"
	"github.com/andreeyka/llm-guard/engine"
)

// Report rotation before the engine redacts storage errors to CodeHistory.
func withHistoryRotationReport(s engine.StateStore, epoch string) engine.StateStore {
	return &historyRotationStore{StateStore: s, report: func() { slog.Warn("history key rotation required", "epoch", epoch) }}
}

type historyRotationStore struct {
	engine.StateStore
	report func()
	// The host keeps one history store and its epoch fixed until shutdown.
	// Publish and Renew share this guard, including concurrent failures.
	reportOnce sync.Once
}

func (s *historyRotationStore) Publish(ctx context.Context, scope engine.Scope, id string, snapshot engine.StateSnapshot) error {
	return s.check(s.StateStore.Publish(ctx, scope, id, snapshot))
}

func (s *historyRotationStore) Renew(ctx context.Context, scope engine.Scope, parent, completed string, snapshot engine.StateSnapshot) error {
	return s.check(s.StateStore.Renew(ctx, scope, parent, completed, snapshot))
}

func (s *historyRotationStore) check(err error) error {
	if errors.Is(err, store.ErrRotationRequired) {
		s.reportOnce.Do(s.report)
	}
	return err
}
