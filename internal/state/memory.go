package state

import (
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
type chain struct {
	expires   time.Time
	responses map[string]struct{}
	renewals  map[string]struct{}
}
type MemoryHistory struct {
	mu        sync.Mutex
	ttl       time.Duration
	now       func() time.Time
	responses map[responseKey]Snapshot
	chains    map[responseKey]*chain
}

func NewMemoryHistory(ttl time.Duration, now func() time.Time) *MemoryHistory {
	return &MemoryHistory{ttl: ttl, now: now, responses: make(map[responseKey]Snapshot), chains: make(map[responseKey]*chain)}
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
	if len(s.Pairs.values) == 0 {
		return nil
	}
	key := responseKey{scope, id}
	now := h.now()
	if old, ok := h.responses[key]; ok {
		group := responseKey{scope, old.ChainID}
		if !now.Before(h.chains[group].expires) {
			h.remove(group)
		} else {
			if (s.ChainID == "" || s.ChainID == old.ChainID) && maps.Equal(old.Pairs.values, s.Pairs.values) {
				return nil
			}
			return errors.New("response id conflicts with published snapshot")
		}
	}
	if s.ChainID == "" {
		s.ChainID = rand.Text()
	}
	group := responseKey{scope, s.ChainID}
	c := h.liveChain(group, now)
	s.Pairs = s.Pairs.Clone()
	h.responses[key] = s
	c.responses[id] = struct{}{}
	c.expires = now.Add(h.ttl)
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
	if parentID == "" || completedID == "" || parent.ChainID == "" || len(parent.Pairs.values) == 0 ||
		scope.Client == "" || scope.Project == "" || scope.Upstream == "" {
		return errors.New("missing parent snapshot, scope or response id")
	}
	now := h.now()
	key := responseKey{scope, parentID}
	if old, ok := h.responses[key]; ok {
		group := responseKey{scope, old.ChainID}
		if !now.Before(h.chains[group].expires) {
			h.remove(group)
		} else if old.ChainID != parent.ChainID || !maps.Equal(old.Pairs.values, parent.Pairs.values) {
			return errors.New("parent conflicts with published snapshot")
		}
	}
	c := h.liveChain(responseKey{scope, parent.ChainID}, now)
	if _, seen := c.renewals[completedID]; seen {
		return nil
	}
	if _, published := c.responses[completedID]; published {
		return nil
	}
	if _, exists := h.responses[key]; !exists {
		parent.Pairs = parent.Pairs.Clone()
		h.responses[key] = parent
		c.responses[parentID] = struct{}{}
	}
	if c.renewals == nil {
		c.renewals = make(map[string]struct{})
	}
	c.renewals[completedID] = struct{}{}
	c.expires = now.Add(h.ttl)
	return nil
}

func (h *MemoryHistory) liveChain(group responseKey, now time.Time) *chain {
	c := h.chains[group]
	if c != nil && !now.Before(c.expires) {
		h.remove(group)
		c = nil
	}
	if c == nil {
		c = &chain{responses: make(map[string]struct{})}
		h.chains[group] = c
	}
	return c
}
func (h *MemoryHistory) remove(key responseKey) {
	for id := range h.chains[key].responses {
		delete(h.responses, responseKey{key.scope, id})
	}
	delete(h.chains, key)
}
func (h *MemoryHistory) Prune() {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	for key, c := range h.chains {
		if !now.Before(c.expires) {
			h.remove(key)
		}
	}
}
func (h *MemoryHistory) Run(ctx context.Context) {
	ticker := time.NewTicker(min(h.ttl, time.Minute))
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			h.Prune()
		}
	}
}
