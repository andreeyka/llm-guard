package guard

import (
	"context"
	"errors"
	"sync/atomic"
	"time"
)

var (
	errHostCompleted = errors.New("host completed the request")
	errStreamIdle    = errors.New("stream idle timeout")
	errShutdown      = errors.New("plugin shutdown")
)

type boundedOutcome uint8

const (
	boundedDone boundedOutcome = iota
	boundedTimeout
	boundedPanic
)

// Hand-off states between the caller and the worker of bounded.
const (
	handoffPending   int32 = iota
	handoffTaken           // the worker finished first: the caller owns the result
	handoffAbandoned       // the deadline passed first: the worker owns the result
)

// bounded runs fn under a wall-clock deadline. CPA calls plugins without a
// timeout (03 F1) and engine deadlines are cooperative, so the caller is
// answered at the deadline while fn keeps running on its worker goroutine.
//
// Ownership of the result moves exactly once. If the worker finishes first,
// the caller gets the value (or boundedPanic). If the deadline wins, the
// caller gets boundedTimeout and the worker later passes the value to late
// (panicked reports a recovered panic, v is then zero). Nothing is lost:
// whatever fn acquired is released either by the caller or by late.
//
// Callers that operate on an exchange use entryOp instead, which also keeps
// the exchange referenced until fn really returns.
func bounded[T any](parent context.Context, d time.Duration, fn func(context.Context) T, late func(v T, panicked bool)) (T, boundedOutcome) {
	ctx, cancel := context.WithTimeout(parent, d)
	type result struct {
		v        T
		panicked bool
	}
	var state atomic.Int32
	ch := make(chan result, 1)
	spawn(nil, "bounded", func() {
		defer cancel()
		var r result
		func() {
			defer func() {
				if recover() != nil {
					r = result{panicked: true}
				}
			}()
			r.v = fn(ctx)
		}()
		if state.CompareAndSwap(handoffPending, handoffTaken) {
			ch <- r
			return
		}
		if late != nil {
			guarded(func() { late(r.v, r.panicked) })
		}
	})
	select {
	case r := <-ch:
		return deliver(r.v, r.panicked)
	case <-ctx.Done():
		if state.CompareAndSwap(handoffPending, handoffAbandoned) {
			var zero T
			return zero, boundedTimeout
		}
		r := <-ch // the worker won the race and is handing over
		return deliver(r.v, r.panicked)
	}
}

func deliver[T any](v T, panicked bool) (T, boundedOutcome) {
	if panicked {
		var zero T
		return zero, boundedPanic
	}
	return v, boundedDone
}

// entryOp runs one engine operation of an exchange under a deadline. The
// operation holds its own reference to the entry until it actually returns
// (or panics), so Exchange.Finish and the admission slot wait for it even
// after the host was already answered with a deadline refusal (review B1).
// Each exchange runs its operations sequentially, so background work is
// bounded by the admission slots.
func entryOp[T any](ctx context.Context, t *table, e *entry, name string, d time.Duration, fn func(context.Context) T) (T, boundedOutcome) {
	// Annotate under the caller's reference: a panic must not leak a worker reference.
	ctx = e.ctx(ctx)
	// The caller must already own a reference; false means it broke that rule.
	if !e.tryHold() {
		var zero T
		return zero, boundedTimeout
	}
	return bounded(ctx, d, func(ctx context.Context) T {
		start := time.Now()
		defer func() {
			t.timings.observe(name, time.Since(start))
			t.release(e)
		}()
		return fn(ctx)
	}, nil)
}
