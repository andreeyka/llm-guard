// Package storetest contains the shared StateStore behavioral contract. Hosts
// and the engine memory store can run it with their own construction function.
package storetest

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine"
)

// Factory constructs a fresh, empty store for one test. The store must use
// a one-hour TTL and read time from clock.
type Factory func(t *testing.T, clock func() time.Time) engine.StateStore

var scope = engine.Scope{Tenant: "tenant", Client: "client", Backend: "backend"}

func sample() engine.StateSnapshot {
	return engine.StateSnapshot{Pairs: []engine.ReplacementPair{{Marker: "a", Original: "one"}, {Marker: "b", Original: "two"}}}
}
func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func load(t *testing.T, s engine.StateStore, id string) engine.StateSnapshot {
	t.Helper()
	p, ok, err := s.Load(t.Context(), scope, id)
	if err != nil || !ok {
		t.Fatal("load", id, ok, err)
	}
	// Snapshot pair order is explicitly insignificant in the engine contract.
	slices.SortFunc(p.Pairs, func(a, b engine.ReplacementPair) int {
		return strings.Compare(a.Marker, b.Marker)
	})
	return p
}
func missing(t *testing.T, s engine.StateStore, id string) {
	t.Helper()
	_, ok, err := s.Load(t.Context(), scope, id)
	if err != nil || ok {
		t.Fatal("expected absent", id, err)
	}
}

// Run exercises common semantics, including exact expiry boundaries and no-op
// replay deadlines. All factories must use a one-hour TTL and the given clock.
func Run(t *testing.T, newStore Factory) {
	tests := []struct {
		name string
		run  func(*testing.T, engine.StateStore, *time.Time)
	}{
		{"continuation_branching", func(t *testing.T, s engine.StateStore, now *time.Time) {
			must(t, s.Publish(t.Context(), scope, "root", sample()))
			late := load(t, s, "root")
			late.Pairs = append(late.Pairs, engine.ReplacementPair{Marker: "late", Original: "late-secret"})
			must(t, s.Publish(t.Context(), scope, "late", late))
			branch := load(t, s, "root")
			branch.Pairs = append(branch.Pairs, engine.ReplacementPair{Marker: "branch", Original: "branch-secret"})
			must(t, s.Publish(t.Context(), scope, "branch", branch))
			for _, id := range []string{"branch", "late"} {
				got := load(t, s, id)
				if len(got.Pairs) != 3 {
					t.Fatal("branch inherited later pairs")
				}
				for _, p := range got.Pairs {
					if (id == "branch" && p.Marker == "late") || (id == "late" && p.Marker == "branch") {
						t.Fatal("branch contamination")
					}
				}
			}
		}},
		{"alias_provenance", func(t *testing.T, s engine.StateStore, now *time.Time) {
			source := engine.PairSource{RuleID: "city", EntityType: "city", Origin: engine.Origin{ExchangeID: "ex", OccurrenceID: "occ", RuleVersion: "v1"}}
			p := engine.StateSnapshot{Pairs: []engine.ReplacementPair{{Marker: "alias-a", Original: "city-a", AliasType: "city", Group: "alias-a", Source: source}, {Marker: "alias-b", Original: "city-b", AliasType: "city", Group: "alias-a", Source: source}}}
			must(t, s.Publish(t.Context(), scope, "p", p))
			got := load(t, s, "p")
			for i := range p.Pairs {
				if got.Pairs[i] != p.Pairs[i] {
					t.Fatal("alias/provenance roundtrip")
				}
			}
			p.Pairs[0].Source.RuleID = "later"
			p.Pairs[1].Source.RuleID = "later"
			must(t, s.Publish(t.Context(), scope, "p", p))
			if load(t, s, "p").Pairs[0].Source != source {
				t.Fatal("first provenance overwritten")
			}
			p = load(t, s, "p")
			p.Pairs[1].Group = "alias-b"
			if s.Publish(t.Context(), scope, "p", p) == nil {
				t.Fatal("alias group split accepted")
			}
			p = load(t, s, "p")
			p.Pairs[0].AliasType = "other"
			p.Pairs[1].AliasType = "other"
			if s.Publish(t.Context(), scope, "p", p) == nil {
				t.Fatal("alias type conflict accepted")
			}
		}},
		{"classic_provenance", func(t *testing.T, s engine.StateStore, now *time.Time) {
			p := sample()
			p.Pairs[0].Source = engine.PairSource{RuleID: "rule", EntityType: "token", Origin: engine.Origin{ExchangeID: "ex", OccurrenceID: "occ", RuleVersion: "v1"}}
			must(t, s.Publish(t.Context(), scope, "p", p))
			got := load(t, s, "p")
			if got.Pairs[0] != p.Pairs[0] {
				t.Fatal("classic source lost")
			}
			p.Pairs[0].Source.Origin.RuleVersion = "later"
			must(t, s.Publish(t.Context(), scope, "p", p))
			if load(t, s, "p").Pairs[0] != got.Pairs[0] {
				t.Fatal("source changed on repeat")
			}
		}},
		{"isolation", func(t *testing.T, s engine.StateStore, now *time.Time) {
			must(t, s.Publish(t.Context(), scope, "p", sample()))
			for _, other := range []engine.Scope{{Tenant: "other", Client: scope.Client, Backend: scope.Backend}, {Tenant: scope.Tenant, Client: "other", Backend: scope.Backend}, {Tenant: scope.Tenant, Client: scope.Client, Backend: "other"}} {
				_, ok, err := s.Load(t.Context(), other, "p")
				if err != nil || ok {
					t.Fatal("scope leak", err)
				}
				p := sample()
				p.Pairs[0].Original = "neighbor"
				must(t, s.Publish(t.Context(), other, "p", p))
			}
			if load(t, s, "p").Pairs[0].Original != "one" {
				t.Fatal("scope overwritten")
			}
		}},
		{"detached_forks", func(t *testing.T, s engine.StateStore, now *time.Time) {
			p := sample()
			must(t, s.Publish(t.Context(), scope, "p", p))
			p.Pairs[0].Original = "mutated-input"
			a := load(t, s, "p")
			a.Pairs[0].Original = "mutated-output"
			b := load(t, s, "p")
			if b.Pairs[0].Original != "one" {
				t.Fatal("shared memory")
			}
			b.Pairs = append(b.Pairs, engine.ReplacementPair{Marker: "c", Original: "three"})
			must(t, s.Publish(t.Context(), scope, "child", b))
			if len(load(t, s, "p").Pairs) != 2 {
				t.Fatal("child changed parent")
			}
		}},
		{"publish_repeat_and_conflicts", func(t *testing.T, s engine.StateStore, now *time.Time) {
			p := sample()
			must(t, s.Publish(t.Context(), scope, "p", p))
			p = load(t, s, "p")
			*now = now.Add(time.Minute)
			p.Pairs[0], p.Pairs[1] = p.Pairs[1], p.Pairs[0]
			p.Pairs[0].Source.RuleID = "ignored-provenance"
			must(t, s.Publish(t.Context(), scope, "p", p))
			p.ChainID = ""
			must(t, s.Publish(t.Context(), scope, "p", p))
			p.Pairs[0].Original = "conflict"
			if s.Publish(t.Context(), scope, "p", p) == nil {
				t.Fatal("mapping conflict accepted")
			}
			p = load(t, s, "p")
			p.ChainID = "different"
			if s.Publish(t.Context(), scope, "p", p) == nil {
				t.Fatal("chain conflict accepted")
			}
			*now = now.Add(time.Hour - time.Minute)
			missing(t, s, "p")
			// A clean response is a known parent with no mapping.
			must(t, s.Publish(t.Context(), scope, "empty", engine.StateSnapshot{}))
			if e := load(t, s, "empty"); len(e.Pairs) != 0 || e.ChainID == "" {
				t.Fatal("empty snapshot", e)
			}
		}},
		{"sliding_chain_ttl", func(t *testing.T, s engine.StateStore, now *time.Time) {
			must(t, s.Publish(t.Context(), scope, "p", sample()))
			p := load(t, s, "p")
			*now = now.Add(30 * time.Minute)
			must(t, s.Publish(t.Context(), scope, "child", p))
			*now = now.Add(30 * time.Minute)
			load(t, s, "p")
			*now = now.Add(30*time.Minute - time.Nanosecond)
			load(t, s, "child")
			*now = now.Add(time.Nanosecond)
			missing(t, s, "p")
			missing(t, s, "child")
		}},
		{"renew_idempotent", func(t *testing.T, s engine.StateStore, now *time.Time) {
			must(t, s.Publish(t.Context(), scope, "p", sample()))
			p := load(t, s, "p")
			*now = now.Add(time.Minute)
			must(t, s.Renew(t.Context(), scope, "p", "child", p))
			missing(t, s, "child")
			*now = now.Add(59 * time.Minute)
			must(t, s.Renew(t.Context(), scope, "p", "child", p))
			*now = now.Add(time.Minute)
			missing(t, s, "p")
		}},
		{"renew_published_child", func(t *testing.T, s engine.StateStore, now *time.Time) {
			must(t, s.Publish(t.Context(), scope, "p", sample()))
			p := load(t, s, "p")
			must(t, s.Publish(t.Context(), scope, "child", p))
			*now = now.Add(time.Minute)
			must(t, s.Renew(t.Context(), scope, "p", "child", p))
			*now = now.Add(59 * time.Minute)
			missing(t, s, "p")
		}},
		{"renew_expired_parent", func(t *testing.T, s engine.StateStore, now *time.Time) {
			must(t, s.Publish(t.Context(), scope, "p", sample()))
			p := load(t, s, "p")
			*now = now.Add(time.Hour)
			missing(t, s, "p")
			must(t, s.Renew(t.Context(), scope, "p", "child", p))
			if load(t, s, "p").ChainID != p.ChainID {
				t.Fatal("lost chain")
			}
			missing(t, s, "child")
		}},
		{"renew_conflicts", func(t *testing.T, s engine.StateStore, now *time.Time) {
			must(t, s.Publish(t.Context(), scope, "p", sample()))
			p := load(t, s, "p")
			p.Pairs[0].Original = "other"
			if s.Renew(t.Context(), scope, "p", "child", p) == nil {
				t.Fatal("conflict accepted")
			}
			if load(t, s, "p").Pairs[0].Original != "one" {
				t.Fatal("conflict mutated state")
			}
		}},
		{"cancellation", func(t *testing.T, s engine.StateStore, now *time.Time) {
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if s.Publish(ctx, scope, "p", sample()) == nil {
				t.Fatal("canceled publish")
			}
			missing(t, s, "p")
			must(t, s.Publish(t.Context(), scope, "p", sample()))
			p := load(t, s, "p")
			if _, _, err := s.Load(ctx, scope, "p"); err == nil {
				t.Fatal("canceled load")
			}
			if s.Renew(ctx, scope, "p", "child", p) == nil {
				t.Fatal("canceled renew")
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			now := time.Unix(10000, 0)
			s := newStore(t, func() time.Time { return now })
			tt.run(t, s, &now)
		})
	}
}
