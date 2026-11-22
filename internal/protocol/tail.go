package protocol

import (
	"context"
	"llm-guard/internal/payload"
	"llm-guard/internal/placeholder"
)

// tail retains only a possible incomplete canonical Go envelope. It never
// retains a chunk-backed substring, original or whole response.
// Create one instance per request/logical channel and call it sequentially;
// channel routing, framing and lifecycle cleanup belong to the future caller.
type tail struct {
	resolver payload.Resolver

	pending      [placeholder.MaxOwnTokenBytes - 1]byte
	pendingBytes int
}

func newTail(resolver payload.Resolver) *tail {
	return &tail{resolver: resolver}
}

// Feed releases all text except a possible incomplete own token at the end.
// Restoration uses exactly the nonstream primitive, before committing new
// pending bytes. On error/cancellation it returns no output and leaves the old
// tail unchanged: the caller can abort or retry the same input. Output released
// by earlier successful calls cannot be retracted.
//
// This boundary accepts raw text fragments, not stdin/SDK wire-format events.
// It preserves arbitrary byte splits, including partial UTF-8; the future
// JSON/event framer must handle UTF-8 boundaries and escaping before emission.
// Restored originals are never considered pending input or rescanned.
func (t *tail) Feed(ctx context.Context, text string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	text = string(t.pending[:t.pendingBytes]) + text
	start := placeholder.IncompleteOwnSuffix(text)
	output, err := payload.RestoreText(ctx, t.resolver, text[:start])
	if err != nil {
		return "", err
	}
	clear(t.pending[:])
	t.pendingBytes = copy(t.pending[:], text[start:])
	return output, nil
}

// Finish flushes an incomplete suffix literally, then empties the tail. Unknown
// complete tokens are already released literally by Feed. Repeated Finish calls
// return empty text. Cancellation returns no output and preserves the suffix.
// The caller must invoke this while its output channel is still writable; this
// helper neither completes a lease nor writes from a lifecycle callback.
func (t *tail) Finish(ctx context.Context) (string, error) {
	output, err := payload.RestoreText(ctx, t.resolver, string(t.pending[:t.pendingBytes]))
	if err != nil {
		return "", err
	}
	clear(t.pending[:])
	t.pendingBytes = 0
	return output, nil
}
