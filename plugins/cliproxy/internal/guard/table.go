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

// entry is one admitted exchange. Immutable fields are set before it is
// shared; the rest is guarded by mu.
//
// Lifetime: every user (hook call, executor, stream forwarder, in-flight
// engine operation) holds a reference. The entry becomes terminal when the
// host reports completion, the plugin refuses it or it expires. A terminal
// entry with no references is finalized exactly once: Stream.Finish of a
// fallback stream, Exchange.Finish, then release of its admission slot.
type entry struct {
	key     exchangeKey
	rt      *runtime
	ex      Exchange
	format  wireFormat
	op      engine.Operation
	mode    engine.Mode // the mode of the policy the exchange pinned
	strict  bool        // mask happens in the executor (host-attested route)
	routeID string      // host route attestation, checked by the executor
	digest  [32]byte    // SHA-256 of the body released by intercept_before
	created time.Time
	// annotate adds host fields to the context of every engine call of this
	// exchange (nil: none).
	annotate func(context.Context) context.Context
	note     *exchangeNote

	mu       sync.Mutex
	owner    owner
	refs     int
	delivery *engine.Delivery
	done     bool
	partial  bool
	cancel   func(error) // cancels an executor stream on terminal completion
	history  historyRoute

	fbMu sync.Mutex    // serializes fallback stream hooks; may be held while taking mu, never the reverse
	fb   fallbackState // guarded by fbMu
}

type fallbackState struct {
	stream  Stream
	started bool
	aborted bool
}

func newEntry(rt *runtime, ex Exchange, key exchangeKey, wf wireFormat, op engine.Operation, created time.Time) *entry {
	return &entry{key: key, rt: rt, ex: ex, format: wf, op: op, created: created, refs: 1}
}

// ctx annotates a context for an engine call of this exchange.
// The entry itself travels in the context: the plugin StateStore wrapper
// resolves the history Backend per exchange (credentialStore).
func (e *entry) ctx(ctx context.Context) context.Context {
	ctx = context.WithValue(ctx, entryCtxKey{}, e)
	if e.annotate == nil {
		return ctx
	}
	return e.annotate(ctx)
}

func (e *entry) tryHold() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.done {
		return false
	}
	e.refs++
	return true
}

// setCancel installs the stream cancel function. If the host already
// reported a failed or canceled completion, it cancels immediately (review V2).
func (e *entry) setCancel(cancel func(error)) {
	e.mu.Lock()
	e.cancel = cancel
	failed := e.delivery != nil && e.delivery.Outcome != engine.DeliverySucceeded
	e.mu.Unlock()
	if failed {
		cancel(errHostCompleted)
	}
}

// table holds prepared exchanges by key and finalizes every entry once.
type table struct {
	mu sync.Mutex
	m  map[exchangeKey]*entry
	// cleanup bounds Exchange.Finish and fallback Stream.Finish during finalization.
	cleanup func() (context.Context, context.CancelFunc)
	timings *timings
	onPanic func(string)
}

func newTable(cleanup func() (context.Context, context.CancelFunc)) *table {
	return &table{m: map[exchangeKey]*entry{}, cleanup: cleanup, timings: newTimings()}
}

func (t *table) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.m)
}

// insert publishes a prepared entry. A live duplicate that nobody claimed
// (a repeated intercept_before) is replaced and finished as rejected; a
// claimed duplicate refuses the new admission.
func (t *table) insert(e *entry) bool {
	t.mu.Lock()
	old := t.m[e.key]
	if old != nil {
		old.mu.Lock()
		replaceable := old.owner == ownerNone && !old.done
		old.mu.Unlock()
		if !replaceable {
			t.mu.Unlock()
			return false
		}
	}
	t.m[e.key] = e
	t.mu.Unlock()
	if old != nil {
		t.terminate(old, engine.Delivery{Outcome: engine.DeliveryRejected})
	}
	return true
}

// get is only for table methods; RPC handlers use claim/retain.
func (t *table) get(k exchangeKey) *entry {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.m[k]
}

// retain takes a reference to a live exchange without changing its owner.
func (t *table) retain(k exchangeKey) *entry {
	e := t.get(k)
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.done || e.delivery != nil {
		return nil
	}
	e.refs++
	return e
}

type claimError uint8

const (
	claimOK claimError = iota
	claimMissing
	claimConflict
)

// claim atomically moves an entry to want and takes a reference. Claiming an
// entry already owned by the fallback only adds a reference (stream chunks).
// Strict exchanges and exchanges pinned to a runtime without fallback never
// fall back (review M2: the pinned runtime decides, not the current one).
func (t *table) claim(k exchangeKey, want owner) (*entry, claimError) {
	e := t.get(k)
	if e == nil {
		return nil, claimMissing
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	switch {
	case e.done || e.delivery != nil:
		return nil, claimMissing
	case want == ownerFallback && (e.strict || !e.rt.cfg.FallbackEnabled()):
		return nil, claimConflict
	case e.owner == ownerNone:
		e.owner = want
	case e.owner != want || want == ownerExecutor:
		return nil, claimConflict
	}
	e.refs++
	return e, claimOK
}

// release drops a reference and finalizes a terminal entry.
func (t *table) release(e *entry) {
	e.mu.Lock()
	e.refs--
	d, ok := e.finalizable()
	e.mu.Unlock()
	if ok {
		t.finalize(e, d)
	}
}

// terminate records the terminal outcome (the first one wins), cancels a
// running stream unless delivery succeeded, and finalizes when unused.
func (t *table) terminate(e *entry, d engine.Delivery) {
	e.mu.Lock()
	if e.delivery == nil {
		e.delivery = &d
	}
	cancel := e.cancel
	failed := e.delivery.Outcome != engine.DeliverySucceeded
	fin, ok := e.finalizable()
	e.mu.Unlock()
	if cancel != nil && failed {
		cancel(errHostCompleted)
	}
	if ok {
		t.finalize(e, fin)
	}
}

// complete is request.complete for a key.
func (t *table) complete(k exchangeKey, d engine.Delivery) bool {
	e := t.get(k)
	if e == nil {
		return false
	}
	t.terminate(e, d)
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

// finalize unpublishes the entry and finishes it on its own goroutine, so a
// slow engine never blocks the RPC that happened to drop the last
// reference. The admission slot is released only after Exchange.Finish
// returned: drain waits for it.
func (t *table) finalize(e *entry, d engine.Delivery) {
	t.mu.Lock()
	if t.m[e.key] == e {
		delete(t.m, e.key)
	}
	t.mu.Unlock()
	spawn(t.onPanic, "finalize", func() {
		defer e.rt.release()
		ctx, cancel := t.cleanup()
		defer cancel()
		// Annotation is optional during cleanup: keep the original context if
		// it panics so both stream and exchange finalization still run.
		annotated := false
		guarded(func() {
			ctx = e.ctx(ctx)
			annotated = true
		})
		if !annotated && t.onPanic != nil {
			guarded(func() { t.onPanic("panic:finalize") })
		}
		// No other user exists any more: fbMu is uncontended.
		if s := e.fb.stream; s != nil && e.fb.started {
			e.fb.started = false
			// CPA without patch (в) gives interceptors no stream end (03 F2):
			// the held tail cannot be delivered any more.
			guarded(func() { s.Finish(ctx, engine.StreamEnd{Kind: engine.ClientCanceled}) })
		}
		guarded(func() { e.ex.Finish(ctx, d) })
	})
}

// sweep terminates entries that outlived ttl, e.g. requests whose lifecycle
// event was lost. Referenced entries finalize when their users finish.
func (t *table) sweep(now time.Time, ttl time.Duration) int {
	n := 0
	for _, e := range t.snapshot() {
		if now.Sub(e.created) > ttl {
			t.terminate(e, engine.Delivery{Outcome: engine.DeliveryFailed})
			n++
		}
	}
	return n
}

// terminateAll ends every published entry (final shutdown: no completion
// events will arrive any more).
func (t *table) terminateAll(d engine.Delivery) {
	for _, e := range t.snapshot() {
		t.terminate(e, d)
	}
}

func (t *table) snapshot() []*entry {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]*entry, 0, len(t.m))
	for _, e := range t.m {
		out = append(out, e)
	}
	return out
}

// guarded runs fn, swallowing a panic: cleanup must never take CPA down.
// Never defer a call to guarded: recover only works directly in the deferred function.
func guarded(fn func()) {
	defer func() { _ = recover() }()
	fn()
}
