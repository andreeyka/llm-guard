package legacy_test

import (
	"context"
	"sort"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/store/storetest"
	"github.com/andreeyka/llm-guard/engine"
	"llm-guard/internal/domain"
	"llm-guard/internal/state"
)

// This adapter is test-only. Pairs has no public iterator, so remember the names
// supplied by the shared suite and read values through the public Lookup API.
// No private fields, reflection, or copied memory-store implementation are used.
type adapter struct {
	h     *state.MemoryHistory
	names map[string]bool
}

func scope(s engine.Scope) state.Scope {
	return state.Scope{Project: s.Tenant, Client: s.Client, Upstream: s.Backend}
}
func (a *adapter) input(s engine.StateSnapshot) (state.Snapshot, error) {
	p := state.Snapshot{ChainID: s.ChainID}
	for _, v := range s.Pairs {
		a.names[v.Marker] = true
		secret, err := domain.NewSecretText(v.Original)
		if err != nil {
			return p, err
		}
		if err = p.Pairs.Remember(domain.Placeholder(v.Marker), secret); err != nil {
			return p, err
		}
	}
	return p, nil
}
func (a *adapter) Load(ctx context.Context, s engine.Scope, id string) (engine.StateSnapshot, bool, error) {
	p, ok, err := a.h.Load(ctx, scope(s), id)
	if err != nil || !ok {
		return engine.StateSnapshot{}, ok, err
	}
	out := engine.StateSnapshot{ChainID: p.ChainID}
	for name := range a.names {
		if v, found := p.Pairs.Lookup(domain.Placeholder(name)); found {
			out.Pairs = append(out.Pairs, engine.ReplacementPair{Marker: name, Original: v.Reveal()})
		}
	}
	sort.Slice(out.Pairs, func(i, j int) bool { return out.Pairs[i].Marker < out.Pairs[j].Marker })
	return out, true, nil
}
func (a *adapter) Publish(ctx context.Context, s engine.Scope, id string, p engine.StateSnapshot) error {
	in, err := a.input(p)
	if err != nil {
		return err
	}
	return a.h.Save(ctx, scope(s), id, in)
}
func (a *adapter) Renew(ctx context.Context, s engine.Scope, parent, child string, p engine.StateSnapshot) error {
	in, err := a.input(p)
	if err != nil {
		return err
	}
	return a.h.Renew(ctx, scope(s), parent, child, in)
}
func TestMemoryContract(t *testing.T) {
	storetest.Run(t, func(t *testing.T, clock func() time.Time) engine.StateStore {
		return &adapter{state.NewMemoryHistory(time.Hour, clock), make(map[string]bool)}
	})
}
