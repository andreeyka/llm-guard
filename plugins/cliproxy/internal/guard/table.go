package guard

import (
	"context"
	"sync"
	"time"

	"github.com/andreeyka/llm-guard/engine"
)

// owner is the plugin-internal ownership automaton of a prepared exchange
// (06 §2.1). It never comes from client input.
type owner uint8

const (
	ownerNone     owner = iota // prepared by intercept_before, unclaimed
	ownerExecutor              // claimed by our executor: response hooks skip it
	ownerFallback              // restored by response hooks: the executor refuses it
)

// entry is one admitted exchange. Immutable fields are set before insertion;
// the rest is guarded by mu.
type entry struct {
	key     exchangeKey
	rt      *runtime
	ex      Exchange
	format  wireFormat
	op      engine.Operation
	strict  bool     // mask happens in the executor (host-attested route)
	routeID string   // host route attestation, checked by the executor
	digest  [32]byte // SHA-256 of the body released by intercept_before
	created time.Time

	mu       sync.Mutex
	owner    owner
	refs     int
	delivery *engine.Delivery
	done     bool
	partial  bool
	cancel   func(error)   // cancels an executor stream on terminal completion
	fb       fallbackState // interceptor fallback stream, guarded by mu
}

type fallbackState struct {
	stream  Stream
	started bool
	aborted bool
}

// table holds live exchanges by key. Every entry is finished exactly once:
// when the host reported completion and no executor/hook still uses it.
type table struct {
	mu sync.Mutex
	m  map[exchangeKey]*entry
	// cleanup bounds Exchange.Finish and fallback Stream.Finish during finalization.
	cleanup func() (context.Context, context.CancelFunc)
}

func newTable(cleanup func() (context.Context, context.CancelFunc)) *table {
	return &table{m: map[exchangeKey]*entry{}, cleanup: cleanup}
}

func (t *table) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.m)
}

// insert stores a prepared entry. A live duplicate that nobody claimed yet
// (a repeated intercept_before) is replaced and finished as rejected; a
// claimed duplicate refuses the new admission.
func (t *table) insert(e *entry) bool {
	t.mu.Lock()
	old := t.m[e.key]
	if old != nil {
		old.mu.Lock()
		replaceable := old.owner == ownerNone && old.refs == 0 && !old.done
		if !replaceable {
			old.mu.Unlock()
			t.mu.Unlock()
			return false
		}
		old.done = true
		old.mu.Unlock()
	}
	t.m[e.key] = e
	t.mu.Unlock()
	if old != nil {
		t.finalize(old, engine.Delivery{Outcome: engine.DeliveryRejected})
	}
	return true
}

func (t *table) get(k exchangeKey) *entry {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.m[k]
}

type claimError uint8

const (
	claimOK claimError = iota
	claimMissing
	claimConflict
)

// claim atomically moves an entry to want and takes a reference. Claiming an
// entry already owned by want only adds a reference (fallback stream chunks).
func (t *table) claim(k exchangeKey, want owner) (*entry, claimError) {
	e := t.get(k)
	if e == nil {
		return nil, claimMissing
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	switch {
	case e.done:
		return nil, claimMissing
	case want == ownerFallback && e.strict:
		return nil, claimConflict
	case e.owner == ownerNone:
		e.owner = want
	case e.owner != want || want == ownerExecutor:
		return nil, claimConflict
	}
	e.refs++
	return e, claimOK
}

// release drops a reference and finalizes the entry if it was completed.
func (t *table) release(e *entry) {
	e.mu.Lock()
	e.refs--
	d, ok := e.finalizable()
	e.mu.Unlock()
	if ok {
		t.remove(e)
		t.finalize(e, d)
	}
}

// complete records the host's terminal outcome. It cancels an executor
// stream still pumping after client cancellation or failure.
func (t *table) complete(k exchangeKey, d engine.Delivery) bool {
	e := t.get(k)
	if e == nil {
		return false
	}
	e.mu.Lock()
	if e.delivery == nil {
		e.delivery = &d
	}
	cancel := e.cancel
	fin, ok := e.finalizable()
	e.mu.Unlock()
	if cancel != nil && d.Outcome != engine.DeliverySucceeded {
		cancel(errHostCompleted)
	}
	if ok {
		t.remove(e)
		t.finalize(e, fin)
	}
	return true
}

// finalizable must be called with e.mu held; it marks the entry done.
func (e *entry) finalizable() (engine.Delivery, bool) {
	if e.done || e.delivery == nil || e.refs > 0 {
		return engine.Delivery{}, false
	}
	e.done = true
	return *e.delivery, true
}

func (t *table) remove(e *entry) {
	t.mu.Lock()
	if t.m[e.key] == e {
		delete(t.m, e.key)
	}
	t.mu.Unlock()
}

// finalize finishes the fallback stream (CPA gives interceptors no stream
// end, so the held tail cannot be delivered: 03 F2), then the exchange, and
// releases the admission slot. It runs once per entry.
func (t *table) finalize(e *entry, d engine.Delivery) {
	defer e.rt.release()
	ctx, cancel := t.cleanup()
	defer cancel()
	if s := e.fb.stream; s != nil && e.fb.started {
		e.fb.started = false
		guarded(func() { s.Finish(ctx, engine.StreamEnd{Kind: engine.ClientCanceled}) })
	}
	if e.partial {
		d.WrittenBytesKnown = false
	}
	guarded(func() { e.ex.Finish(ctx, d) })
}

// sweep finishes entries that outlived ttl without a completion event, e.g.
// requests whose lifecycle event was lost. Referenced entries are bounded by
// stream deadlines and finalize on release.
func (t *table) sweep(now time.Time, ttl time.Duration) int {
	t.mu.Lock()
	var stale []*entry
	for _, e := range t.m {
		if now.Sub(e.created) > ttl {
			stale = append(stale, e)
		}
	}
	t.mu.Unlock()
	n := 0
	for _, e := range stale {
		if t.complete(e.key, engine.Delivery{Outcome: engine.DeliveryFailed}) {
			n++
		}
	}
	return n
}

// guarded runs fn, swallowing a panic: cleanup must never take CPA down.
func guarded(fn func()) {
	defer func() { _ = recover() }()
	fn()
}
