package state

import (
	"container/list"
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"time"
)

type responseKey struct {
	scope Scope
	id    string
}

var ErrHistoryFull = errors.New("history memory budget exceeded")

type chain struct {
	used      int64
	element   *list.Element
	expires   time.Time
	responses map[string]struct{}
	renewals  map[string]struct{}
}
type MemoryHistory struct {
	used, maxBytes int64
	order          list.List
	mu             sync.Mutex
	ttl            time.Duration
	now            func() time.Time
	responses      map[responseKey]Snapshot
	chains         map[responseKey]*chain
}

func NewMemoryHistory(ttl time.Duration, maxBytes int64, now func() time.Time) *MemoryHistory {
	return &MemoryHistory{ttl: ttl, maxBytes: maxBytes, now: now, responses: make(map[responseKey]Snapshot), chains: make(map[responseKey]*chain)}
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
	group := responseKey{scope, s.ChainID}
	if !h.now().Before(h.chains[group].expires) {
		h.remove(group)
		return Snapshot{}, false, nil
	}
	s.Pairs = s.Pairs.Clone()
	return s, true, nil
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
	oldGroup := responseKey{scope, old.ChainID}
	if exists && h.currentChain(oldGroup, now) != nil {
		if (s.ChainID == "" || s.ChainID == old.ChainID) && old.Pairs.sameMappings(s.Pairs) {
			return nil
		}
		return errors.New("response id conflicts with published snapshot")
	}
	if s.ChainID == "" {
		s.ChainID = rand.Text()
	}
	group := responseKey{scope, s.ChainID}
	c := h.currentChain(group, now)
	delta := snapshotBytes(scope, id, s)
	if !h.fits(group, c, delta) {
		return ErrHistoryFull
	}
	if exists {
		h.remove(oldGroup)
	}
	c = h.liveChain(group, now)
	s.Pairs = s.Pairs.Clone()
	h.responses[key] = s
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
	oldGroup := responseKey{scope, old.ChainID}
	liveParent := exists && h.currentChain(oldGroup, now) != nil
	if liveParent && (old.ChainID != parent.ChainID || !old.Pairs.sameMappings(parent.Pairs)) {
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
	if !liveParent {
		delta += snapshotBytes(scope, parentID, parent)
	}
	if !h.fits(group, c, delta) {
		return ErrHistoryFull
	}
	if exists && !liveParent {
		h.remove(oldGroup)
	}
	c = h.liveChain(group, now)
	if !liveParent {
		parent.Pairs = parent.Pairs.Clone()
		h.responses[key] = parent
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
func chainBytes(k responseKey) int64 { return 128 + scopeBytes(k.scope) + int64(len(k.id)) }
func snapshotBytes(scope Scope, id string, s Snapshot) int64 {
	n := 128 + scopeBytes(scope) + int64(len(id)) + int64(len(s.ChainID))
	for k, v := range s.Pairs.values {
		n += 64 + int64(len(k)) + int64(len(v.Reveal()))
	}
	for k, v := range s.Pairs.aliases {
		n += 48 + int64(len(k)) + int64(len(v))
	}
	for k, v := range s.Pairs.groups {
		n += 48 + int64(len(k)) + int64(len(v))
	}
	for k, v := range s.Pairs.sources {
		n += 128 + int64(len(k)) + int64(len(v.RuleID)) + int64(len(v.Type)) +
			int64(len(v.Origin.ExchangeID)) + int64(len(v.Origin.OccurrenceID)) + int64(len(v.Origin.RuleVersion))
	}
	return n
}
