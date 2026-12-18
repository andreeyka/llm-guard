package engine

import (
	"context"
	"errors"
	"time"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/state"
)

// Origin identifies the request occurrence that established a reversible pair.
// RuleVersion is that occurrence's rule revision, not the current policy revision.
type Origin struct{ ExchangeID, OccurrenceID, RuleVersion string }

// PairSource attributes the first occurrence of a marker or alias group.
type PairSource struct {
	Origin             Origin
	RuleID, EntityType string
}

// ReplacementPair is sensitive state, never a journal or public HTTP DTO.
// Original is plaintext and must not be logged or generically JSON-serialized.
// AliasType and Group are empty for classic markers. All forms of an alias share
// the lexicographically smallest marker as Group; provenance belongs to that group.
// A zero Source means no recorded first occurrence.
type ReplacementPair struct {
	Marker           string
	Original         string `json:"-"`
	AliasType, Group string
	Source           PairSource
}

// StateSnapshot is a typed, independently owned snapshot. Pairs are unique by
// Marker; order is insignificant. Mapping equality compares Marker, Original,
// AliasType and Group (not provenance). Stores must validate collisions and clone
// slices before retaining/returning them. No codec is required for memory storage;
// persistent implementations own versioning, encryption and explicit secret codecs.
type StateSnapshot struct {
	// baseID is an untrusted optimization hint; it retains no store nodes.
	baseID      string
	baseScope   state.Scope
	baseChainID string
	ChainID     string
	Pairs       []ReplacementPair
}

// WithBase returns a copy with an untrusted optimization hint bound to scope
// and the current ChainID. Stores call it when loading a snapshot.
func (s StateSnapshot) WithBase(scope Scope, id string) StateSnapshot {
	s.baseID, s.baseScope, s.baseChainID = id, stateScope(scope), s.ChainID
	return s
}

// Base returns the hint only for its original scope and chain. It grants no
// access: a store must look up the candidate in its own scope and chain and
// verify every base pair, including provenance, before storing a delta.
func (s StateSnapshot) Base(scope Scope) (string, bool) {
	if s.baseID == "" || s.baseScope != stateScope(scope) || s.baseChainID != s.ChainID {
		return "", false
	}
	return s.baseID, true
}

// StateStore isolates every key by the entire Scope and response ID. Store TTL is
// configured by its implementation, matching state.History; calls do not override
// it. Missing/expired entries are (zero,false,nil); errors are never cache misses.
// Empty scope components or IDs are invalid for persistence. Implementations are
// concurrency-safe and must honor context before mutation.
//
// Expiry is per chain: every response published into a chain shares one
// deadline, extended by each new publication and by Renew. An expired chain is
// gone as a whole: Load misses every member, and a later Publish under a
// member ID starts a fresh chain. Every implementation, the memory store and
// the persistent store alike, follows these semantics:
//   - expired chains are removed (lazily on access and by the store's pruning);
//   - every snapshot an Exchange holds is a detached copy, so a store may
//     prune or rewrite its entries while an Exchange still uses its copy;
//   - Renew may restore the parent an Exchange loaded after the chain expired,
//     republishing exactly that loaded snapshot and nothing of the child.
type StateStore interface {
	// Load returns a detached snapshot without extending chain TTL.
	Load(context.Context, Scope, string) (StateSnapshot, bool, error)
	// Publish is atomic put-if-absent-or-identical. Empty Pairs record a known
	// parent with no mapping: a continuation of a clean response loads it.
	// An absent ChainID allocates a fresh chain for a new entry. For an existing
	// entry, an empty or matching ChainID plus identical mappings is a no-op
	// WITHOUT TTL renewal. Conflicting live mappings/chain are errors. A new
	// publication extends TTL for its entire chain; expired chains are removed.
	Publish(context.Context, Scope, string, StateSnapshot) error
	// Renew extends a loaded parent after delivery of an unstored continuation.
	// It may republish only that original parent snapshot after expiry. It never
	// stores the child mappings. Completed IDs already renewed/published in a
	// live chain are no-ops without TTL extension. Conflicting live parent
	// mappings/chain fail. ParentID, completedID, ChainID and Pairs are required.
	Renew(ctx context.Context, scope Scope, parentID, completedID string, parent StateSnapshot) error
}

// DefaultMemoryStoreMaxBytes is the recommended retained-history budget for hosts
// using a MemoryStore. NewMemoryStore still requires an explicit positive MaxBytes.
const DefaultMemoryStoreMaxBytes int64 = 256 << 20

// MemoryStoreOptions configures chain expiration and memory bounds.
// TTL and MaxBytes must be positive. MaxBytes bounds retained pairs, response
// IDs and renewal IDs using an estimate including fixed entry overhead.
// Oldest chains (by last publication/renewal) are evicted first; a continuation
// of an evicted chain fails as missing_parent.
// Nil Clock uses time.Now; a custom Clock must not move backwards.
type MemoryStoreOptions struct {
	TTL      time.Duration
	MaxBytes int64
	Clock    func() time.Time
}

// MemoryStore is the process-local StateStore. Expired chains disappear on
// access; Prune removes every expired chain, and the host calls it
// periodically (for example every min(TTL, 1 minute)) to bound memory.
type MemoryStore struct{ h *state.MemoryHistory }

// NewMemoryStore constructs an empty memory store.
func NewMemoryStore(o MemoryStoreOptions) (*MemoryStore, error) {
	if o.TTL <= 0 || o.MaxBytes <= 0 {
		return nil, &Fault{Code: CodeInvalidOptions, Stage: StageNew, Reason: "memory store TTL and MaxBytes must be positive"}
	}
	if o.Clock == nil {
		o.Clock = time.Now
	}
	return &MemoryStore{h: state.NewMemoryHistory(o.TTL, o.MaxBytes, o.Clock)}, nil
}

// Load implements [StateStore]. It returns an error for an incomplete scope
// or an empty id.
func (s *MemoryStore) Load(ctx context.Context, scope Scope, id string) (StateSnapshot, bool, error) {
	if scope.Tenant == "" || scope.Client == "" || scope.Backend == "" || id == "" {
		return StateSnapshot{}, false, errKey
	}
	snap, ok, err := s.h.Load(ctx, stateScope(scope), id)
	if err != nil || !ok {
		return StateSnapshot{}, false, err
	}
	return publicSnapshot(snap), true, nil
}

// Publish implements [StateStore]. It returns a [Fault] with [CodeHistory]
// when the memory budget is exceeded.
func (s *MemoryStore) Publish(ctx context.Context, scope Scope, id string, snap StateSnapshot) error {
	internal, err := coreSnapshot(snap)
	if err != nil {
		return err
	}
	return memoryStoreError(s.h.Save(ctx, stateScope(scope), id, internal))
}

// Renew implements [StateStore]. It returns a [Fault] with [CodeHistory]
// when the memory budget is exceeded.
func (s *MemoryStore) Renew(ctx context.Context, scope Scope, parentID, completedID string, parent StateSnapshot) error {
	internal, err := coreSnapshot(parent)
	if err != nil {
		return err
	}
	return memoryStoreError(s.h.Renew(ctx, stateScope(scope), parentID, completedID, internal))
}

func memoryStoreError(err error) error {
	if errors.Is(err, state.ErrHistoryFull) {
		return &Fault{Code: CodeHistory, Stage: StageFinish, Reason: "history memory budget exceeded"}
	}
	return err
}

// Prune removes every expired chain.
func (s *MemoryStore) Prune() { s.h.Prune() }

// stateScope keeps the whole trusted scope in the key: tenant, client and the
// backend namespace (provider, format and credential identity).
func stateScope(s Scope) state.Scope {
	return state.Scope{Project: s.Tenant, Client: s.Client, Upstream: s.Backend}
}

var (
	errSnapshot = errors.New("invalid state snapshot")
	errKey      = errors.New("missing history scope or response id")
)

func publicSnapshot(s state.Snapshot) StateSnapshot {
	entries := s.Pairs.Entries()
	out := StateSnapshot{baseID: s.BaseID, baseScope: s.BaseScope, baseChainID: s.BaseChainID, ChainID: s.ChainID, Pairs: make([]ReplacementPair, len(entries))}
	for i, e := range entries {
		p := ReplacementPair{Marker: string(e.Marker), Original: e.Original.Reveal(), AliasType: string(e.AliasType), Group: string(e.Group)}
		if e.Sourced {
			o := e.Source.Origin
			p.Source = PairSource{Origin: Origin{ExchangeID: o.ExchangeID, OccurrenceID: o.OccurrenceID, RuleVersion: o.RuleVersion},
				RuleID: string(e.Source.RuleID), EntityType: string(e.Source.Type)}
		}
		out.Pairs[i] = p
	}
	return out
}

func coreSnapshot(s StateSnapshot) (state.Snapshot, error) {
	entries := make([]state.Entry, len(s.Pairs))
	for i, p := range s.Pairs {
		original, err := domain.NewSecretText(p.Original)
		if err != nil {
			return state.Snapshot{}, errSnapshot
		}
		e := state.Entry{Marker: domain.Placeholder(p.Marker), Original: original, AliasType: domain.EntityType(p.AliasType), Group: domain.Placeholder(p.Group)}
		if p.Source != (PairSource{}) {
			o := p.Source.Origin
			e.Sourced = true
			e.Source = state.PairSource{Origin: domain.Origin{ExchangeID: o.ExchangeID, OccurrenceID: o.OccurrenceID, RuleVersion: o.RuleVersion},
				RuleID: domain.RuleID(p.Source.RuleID), Type: domain.EntityType(p.Source.EntityType)}
		}
		entries[i] = e
	}
	pairs, err := state.PairsFromEntries(entries)
	if err != nil {
		return state.Snapshot{}, errSnapshot
	}
	return state.Snapshot{ChainID: s.ChainID, BaseID: s.baseID, BaseScope: s.baseScope, BaseChainID: s.baseChainID, Pairs: pairs}, nil
}

// KeyMaterial is sensitive marker-generation material, not storage encryption.
// ID identifies its epoch for cache isolation; it never changes the history Scope.
// Bytes must contain exactly 32 bytes; Begin refuses invalid provider material.
// It must be copied before retention and never exposed in events.
type KeyMaterial struct {
	ID    string
	Bytes []byte `json:"-"`
}

// KeyProvider supplies current marker material. Historical-key lookup and durable
// store encryption key rotation belong to the persistent adapter, not this API.
// Current may receive an empty Backend before deferred binding. Providers may
// return a tenant/client key (including the existing global key); otherwise they
// must reject. Binding never rotates pinned key material midway through Mask.
type KeyProvider interface {
	Current(context.Context, Scope) (KeyMaterial, error)
}
