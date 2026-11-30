package legacy_test

import (
	"context"
	"errors"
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
	groups := map[string]map[string]string{}
	kinds := map[string]string{}
	for _, v := range s.Pairs {
		a.names[v.Marker] = true
		secret, err := domain.NewSecretText(v.Original)
		if err != nil {
			return p, err
		}
		if err = p.Pairs.Remember(domain.Placeholder(v.Marker), secret); err != nil {
			return p, err
		}
		if v.AliasType != "" {
			if groups[v.Group] == nil {
				groups[v.Group] = map[string]string{}
			}
			groups[v.Group][v.Marker] = v.Original
			kinds[v.Group] = v.AliasType
		}
	}
	for group, forms := range groups {
		first := ""
		for k := range forms {
			if first == "" || k < first {
				first = k
			}
		}
		if first != group {
			return p, errors.New("invalid alias group")
		}
		if err := p.Pairs.RememberAlias(domain.EntityType(kinds[group]), forms); err != nil {
			return p, err
		}
	}
	for _, v := range s.Pairs {
		if v.Source != (engine.PairSource{}) {
			p.Pairs.Attribute(domain.Placeholder(v.Marker), state.PairSource{RuleID: domain.RuleID(v.Source.RuleID), Type: domain.EntityType(v.Source.EntityType), Origin: domain.Origin{ExchangeID: v.Source.Origin.ExchangeID, OccurrenceID: v.Source.Origin.OccurrenceID, RuleVersion: v.Source.Origin.RuleVersion}})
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
			pair := engine.ReplacementPair{Marker: name, Original: v.Reveal()}
			if kind, ok := p.Pairs.AliasForms()[domain.Placeholder(name)]; ok {
				pair.AliasType = string(kind)
				// This legacy-only suite uses one paradigm per entity type;
				// the old API has no Group accessor. The split-group conflict
				// is nevertheless checked by MemoryHistory.sameMappings.
				for marker, k := range p.Pairs.AliasForms() {
					if k == kind && (pair.Group == "" || string(marker) < pair.Group) {
						pair.Group = string(marker)
					}
				}
			}
			if source, ok := p.Pairs.Source(domain.Placeholder(name)); ok {
				pair.Source = engine.PairSource{RuleID: string(source.RuleID), EntityType: string(source.Type), Origin: engine.Origin{ExchangeID: source.Origin.ExchangeID, OccurrenceID: source.Origin.OccurrenceID, RuleVersion: source.Origin.RuleVersion}}
			}
			out.Pairs = append(out.Pairs, pair)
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
