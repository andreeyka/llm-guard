package state

import (
	"container/list"
	"context"
	"crypto/rand"
	"errors"
	"maps"
	"sync"
	"time"
)

type responseKey struct {
	scope Scope
	id    string
}

var ErrHistoryFull = errors.New("history memory budget exceeded")

// memoryNode is immutable. Its pairs contain only additions to parent.
// Nodes are removed with their entire chain, so a live descendant never loses
// a base. Snapshots that do not extend a verified base are independent roots.
type memoryNode struct {
	chainID string
	parent  *memoryNode
	pairs   Pairs
}

type chain struct {
	latest     *memoryNode
	cache      Pairs
	cacheBytes int64
	used       int64
	element    *list.Element
	expires    time.Time
	responses  map[string]struct{}
	renewals   map[string]struct{}
}
type MemoryHistory struct {
	used, maxBytes int64
	order          list.List
	mu             sync.Mutex
	ttl            time.Duration
	now            func() time.Time
	responses      map[responseKey]*memoryNode
	chains         map[responseKey]*chain
}

func NewMemoryHistory(ttl time.Duration, maxBytes int64, now func() time.Time) *MemoryHistory {
	return &MemoryHistory{ttl: ttl, maxBytes: maxBytes, now: now, responses: make(map[responseKey]*memoryNode), chains: make(map[responseKey]*chain)}
}
func (h *MemoryHistory) Load(ctx context.Context, scope Scope, id string) (Snapshot, bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return Snapshot{}, false, e
	}
	s, ok := h.responses[responseKey{scope, id}]
	if !ok {
		return Snapshot{}, false, nil
	}
	group := responseKey{scope, s.chainID}
	if !h.now().Before(h.chains[group].expires) {
		h.remove(group)
		return Snapshot{}, false, nil
	}
	c := h.chains[group]
	pairs := h.pairs(c, s)
	if c.latest == s {
		pairs = pairs.Clone()
	}
	return Snapshot{ChainID: s.chainID, BaseID: id, BaseScope: scope, BaseChainID: s.chainID, Pairs: pairs}, true, nil
}
func (h *MemoryHistory) Save(ctx context.Context, scope Scope, id string, s Snapshot) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return e
	}
	if id == "" || scope.Client == "" || scope.Project == "" || scope.Upstream == "" {
		return errors.New("missing history scope or response id")
	}
	key := responseKey{scope, id}
	now := h.now()
	old, exists := h.responses[key]
	oldGroup := responseKey{scope, ""}
	if exists {
		oldGroup.id = old.chainID
	}
	if exists && h.currentChain(oldGroup, now) != nil {
		if (s.ChainID == "" || s.ChainID == old.chainID) && h.pairs(h.chains[oldGroup], old).sameMappings(s.Pairs) {
			return nil
		}
		return errors.New("response id conflicts with published snapshot")
	}
	if s.ChainID == "" {
		s.ChainID = rand.Text()
	}
	group := responseKey{scope, s.ChainID}
	c := h.currentChain(group, now)
	node, cacheBytes, delta := h.prepare(scope, id, s, c)
	if !h.fits(group, c, delta) {
		return ErrHistoryFull
	}
	if exists {
		h.remove(oldGroup)
	}
	c = h.liveChain(group, now)
	h.install(c, node, s.Pairs, cacheBytes)
	h.responses[key] = node
	c.responses[id] = struct{}{}
	h.charge(c, delta, now)

	return nil
}

// Renew uses the snapshot acquired when the request began. A long-running turn
// can finish after expiry, but may republish only the original parent snapshot.
func (h *MemoryHistory) Renew(ctx context.Context, scope Scope, parentID, completedID string, parent Snapshot) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if parentID == "" || completedID == "" || parent.ChainID == "" ||
		scope.Client == "" || scope.Project == "" || scope.Upstream == "" {
		return errors.New("missing parent snapshot, scope or response id")
	}
	now := h.now()
	key := responseKey{scope, parentID}
	old, exists := h.responses[key]
	oldGroup := responseKey{scope, ""}
	if exists {
		oldGroup.id = old.chainID
	}
	liveParent := exists && h.currentChain(oldGroup, now) != nil
	if liveParent && (old.chainID != parent.ChainID || !h.pairs(h.chains[oldGroup], old).sameMappings(parent.Pairs)) {
		return errors.New("parent conflicts with published snapshot")
	}
	group := responseKey{scope, parent.ChainID}
	c := h.currentChain(group, now)
	if c != nil {
		if _, seen := c.renewals[completedID]; seen {
			return nil
		}
		if _, published := c.responses[completedID]; published {
			return nil
		}
	}
	delta := int64(64) + int64(len(completedID))
	var node *memoryNode
	var cacheBytes int64
	if !liveParent {
		var added int64
		node, cacheBytes, added = h.prepare(scope, parentID, parent, c)
		delta += added
	}
	if !h.fits(group, c, delta) {
		return ErrHistoryFull
	}
	if exists && !liveParent {
		h.remove(oldGroup)
	}
	c = h.liveChain(group, now)
	if !liveParent {
		h.install(c, node, parent.Pairs, cacheBytes)
		h.responses[key] = node
		c.responses[parentID] = struct{}{}
	}
	if c.renewals == nil {
		c.renewals = make(map[string]struct{})
	}
	c.renewals[completedID] = struct{}{}
	h.charge(c, delta, now)

	return nil
}

func (h *MemoryHistory) liveChain(group responseKey, now time.Time) *chain {
	c := h.chains[group]
	if c != nil && !now.Before(c.expires) {
		h.remove(group)
		c = nil
	}
	if c == nil {
		c = &chain{responses: make(map[string]struct{}), used: chainBytes(group)}
		c.element = h.order.PushBack(group)
		h.used += c.used
		h.chains[group] = c
	}
	return c
}

// currentChain inspects expiry without mutation so rejected writes are atomic.
func (h *MemoryHistory) currentChain(group responseKey, now time.Time) *chain {
	c := h.chains[group]
	if c != nil && now.Before(c.expires) {
		return c
	}
	return nil
}

func (h *MemoryHistory) fits(group responseKey, c *chain, delta int64) bool {
	used := chainBytes(group)
	if c != nil {
		used = c.used
	}
	return used <= h.maxBytes && delta <= h.maxBytes-used
}

func (h *MemoryHistory) charge(c *chain, delta int64, now time.Time) {
	c.used += delta
	h.used += delta
	c.expires = now.Add(h.ttl)
	h.order.MoveToBack(c.element)
	// The changed chain fits by itself and is last, so it cannot be evicted.
	for h.used > h.maxBytes {
		h.remove(h.order.Front().Value.(responseKey))
	}
}

func (h *MemoryHistory) remove(key responseKey) {
	c := h.chains[key]
	if c == nil {
		return
	}
	for id := range c.responses {
		delete(h.responses, responseKey{key.scope, id})
	}
	h.used -= c.used
	h.order.Remove(c.element)
	delete(h.chains, key)
}
func (h *MemoryHistory) Prune() {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	for e := h.order.Front(); e != nil; e = h.order.Front() {
		key := e.Value.(responseKey)
		if now.Before(h.chains[key].expires) {
			break
		}
		h.remove(key)
	}
}

// These estimates include retained string bytes and fixed map/list entry costs.
// They bound retained state, not allocator overhead or transient detached copies.
func scopeBytes(s Scope) int64 {
	return int64(len(s.Project)) + int64(len(s.Client)) + int64(len(s.Upstream))
}
func chainBytes(k responseKey) int64 { return 256 + scopeBytes(k.scope) + int64(len(k.id)) }
func snapshotBytes(scope Scope, id string, s Snapshot) int64 {
	return 128 + scopeBytes(scope) + int64(len(id)) + int64(len(s.ChainID)) + pairsBytes(s.Pairs)
}

func pairsBytes(p Pairs) int64 {
	var n int64
	for k, v := range p.values {
		n += 64 + int64(len(k)) + int64(len(v.Reveal()))
	}
	for k, v := range p.aliases {
		n += 48 + int64(len(k)) + int64(len(v))
	}
	for k, v := range p.groups {
		n += 48 + int64(len(k)) + int64(len(v))
	}
	for k, v := range p.sources {
		n += 128 + int64(len(k)) + int64(len(v.RuleID)) + int64(len(v.Type)) +
			int64(len(v.Origin.ExchangeID)) + int64(len(v.Origin.OccurrenceID)) + int64(len(v.Origin.RuleVersion))
	}
	return n
}

// pairs returns a read-only view. The latest materialization avoids walking
// ancestors on the usual sequential path. Older nodes are folded once, with
// no full-snapshot copies at each ancestor.
func (h *MemoryHistory) pairs(c *chain, node *memoryNode) Pairs {
	if c.latest == node {
		return c.cache
	}
	var result Pairs
	for n := node; n != nil; n = n.parent {
		mergePairs(&result, n.pairs)
	}
	return result
}

// prepare validates the hint in this scope and live chain, then verifies all
// base mappings and metadata against the supplied snapshot. A bad hint is only
// an optimization miss, never a reason to import foreign pairs or reject input.
func (h *MemoryHistory) prepare(scope Scope, id string, s Snapshot, c *chain) (*memoryNode, int64, int64) {
	node := &memoryNode{chainID: s.ChainID}
	if c != nil && s.BaseID != "" && s.BaseScope == scope && s.BaseChainID == s.ChainID {
		if base := h.responses[responseKey{scope, s.BaseID}]; base != nil && base.chainID == s.ChainID {
			p := h.pairs(c, base)
			if extendsPairs(s.Pairs, p) {
				node.parent = base
				node.pairs = Pairs{
					values:  addedEntries(s.Pairs.values, p.values),
					aliases: addedEntries(s.Pairs.aliases, p.aliases),
					groups:  addedEntries(s.Pairs.groups, p.groups),
					sources: addedEntries(s.Pairs.sources, p.sources),
				}
			}
		}
	}
	if node.parent == nil {
		node.pairs = s.Pairs.Clone()
	}
	cacheBytes := pairsBytes(s.Pairs)
	delta := snapshotBytes(scope, id, Snapshot{ChainID: s.ChainID, Pairs: node.pairs}) + cacheBytes
	if c != nil {
		delta -= c.cacheBytes
	}
	return node, cacheBytes, delta
}

func (h *MemoryHistory) install(c *chain, node *memoryNode, full Pairs, cacheBytes int64) {
	if node.parent != nil && node.parent == c.latest {
		// Cache maps are separate from every immutable delta and every Load result.
		mergePairs(&c.cache, node.pairs)
	} else {
		c.cache = full.Clone()
	}
	c.latest, c.cacheBytes = node, cacheBytes
}

func extendsPairs(full, base Pairs) bool {
	return containsEntries(full.values, base.values) && containsEntries(full.aliases, base.aliases) &&
		containsEntries(full.groups, base.groups) && containsEntries(full.sources, base.sources)
}
func containsEntries[K comparable, V comparable](full, base map[K]V) bool {
	for k, v := range base {
		if got, ok := full[k]; !ok || got != v {
			return false
		}
	}
	return true
}
func addedEntries[K comparable, V any](full, base map[K]V) map[K]V {
	var added map[K]V
	for k, v := range full {
		if _, ok := base[k]; !ok {
			if added == nil {
				added = make(map[K]V)
			}
			added[k] = v
		}
	}
	return added
}
func mergeMap[K comparable, V any](dst *map[K]V, src map[K]V) {
	if len(src) == 0 {
		return
	}
	if *dst == nil {
		*dst = make(map[K]V, len(src))
	}
	maps.Copy(*dst, src)
}
func mergePairs(dst *Pairs, src Pairs) {
	mergeMap(&dst.values, src.values)
	mergeMap(&dst.aliases, src.aliases)
	mergeMap(&dst.groups, src.groups)
	mergeMap(&dst.sources, src.sources)
}
