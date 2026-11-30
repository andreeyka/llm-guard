package guard

import (
	"context"
	"errors"
	"time"
)

var (
	errHostCompleted = errors.New("host completed the request")
	errStreamIdle    = errors.New("stream idle timeout")
)

type boundedOutcome uint8

const (
	boundedDone boundedOutcome = iota
	boundedTimeout
	boundedPanic
)

// bounded runs fn under a wall-clock deadline. CPA calls plugins without any
// timeout (03 F1) and engine deadlines are cooperative, so the plugin answers
// at the deadline even if fn is still running. fn keeps running in its own
// goroutine until it returns; late then receives its result so the caller
// can release what fn acquired. Panics in fn and late are recovered.
func bounded[T any](parent context.Context, d time.Duration, fn func(context.Context) T, late func(T)) (T, boundedOutcome) {
	ctx, cancel := context.WithTimeout(parent, d)
	type result struct {
		v        T
		panicked bool
	}
	ch := make(chan result, 1)
	go func() {
		defer func() {
			if recover() != nil {
				ch <- result{panicked: true}
			}
		}()
		ch <- result{v: fn(ctx)}
	}()
	select {
	case r := <-ch:
		cancel()
		if r.panicked {
			var zero T
			return zero, boundedPanic
		}
		return r.v, boundedDone
	case <-ctx.Done():
		go func() {
			defer cancel()
			r := <-ch
			if !r.panicked && late != nil {
				guarded(func() { late(r.v) })
			}
		}()
		var zero T
		return zero, boundedTimeout
	}
}
