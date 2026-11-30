package engine

import (
	"context"
	"time"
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
	ChainID string
	Pairs   []ReplacementPair
}

// StateStore isolates every key by the entire Scope and response ID. Store TTL is
// configured by its implementation, matching state.History; calls do not override
// it. Missing/expired entries are (zero,false,nil); errors are never cache misses.
// Empty scope components or IDs are invalid for persistence. Implementations are
// concurrency-safe and must honor context before mutation.
type StateStore interface {
	// Load returns a detached snapshot without extending chain TTL.
	Load(context.Context, Scope, string) (StateSnapshot, bool, error)
	// Publish is atomic put-if-absent-or-identical. Empty Pairs is a no-op.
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

// MemoryStoreOptions configures chain expiration; TTL must be positive.
// Nil Clock uses time.Now. Store lifecycle/cleanup is the implementation's concern.
type MemoryStoreOptions struct {
	TTL   time.Duration
	Clock func() time.Time
}

// NewMemoryStore will construct a typed memory store; the stub refuses creation.
func NewMemoryStore(MemoryStoreOptions) (StateStore, error) { return nil, notImplemented() }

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
