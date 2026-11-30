package protocol

import (
	"bytes"
	"context"
	"errors"
	"unicode/utf8"
)

var (
	ErrSSEInvalidBudget   = errors.New("SSE frame byte budget must be positive")
	ErrSSEFrameTooLarge   = errors.New("SSE frame exceeds byte budget")
	ErrSSEIncompleteFrame = errors.New("SSE stream ends without a blank-line boundary")
	ErrSSEInvalidUTF8     = errors.New("SSE frame is not valid UTF-8")
	ErrSSEFinished        = errors.New("SSE framer is finished")
)

// sseFrame owns one complete wire block, including its blank-line terminator.
// Bytes are copied: neither the input nor subsequent framer calls can change
// them. Comments, empty blocks, unknown fields and field values remain opaque.
// This is framing only, not a parsed event or a JSON/demask result.
type sseFrame struct {
	Bytes []byte
}

// sseFrameValidator may stage consumer work for the complete batch. It must
// treat frames as read-only and publish no state or bytes until Feed or Finish succeeds.
type sseFrameValidator func([]sseFrame) error

// sseFramer splits already SSE-framed bytes, not raw Chat JSON. Use one instance
// sequentially per independent transport stream. It retains only a copied,
// bounded incomplete block plus constant-size scan state; it never scans prior
// fragments again to find a boundary. There is no history, routing or host hook.
// Its zero value is invalid; construct it with newSSEFramer.
type sseFramer struct {
	maxFrameBytes int
	pending       []byte
	preambleBytes int
	scan          sseScanState
	finished      bool
}

type sseScanState struct {
	frameBytes   int
	lineNonempty bool
	afterCR      bool
	completeCR   bool
}

// newSSEFramer requires a positive per-block wire-byte budget, including all
// line endings and the blank-line terminator. It is not an aggregate stream or
// cache-entry quota. Storage grows on demand, never beyond this budget.
func newSSEFramer(maxFrameBytes int) (*sseFramer, error) {
	if maxFrameBytes <= 0 {
		return nil, ErrSSEInvalidBudget
	}
	return &sseFramer{maxFrameBytes: maxFrameBytes}, nil
}

// Feed accepts arbitrary raw-byte fragments, including split UTF-8 and CRLF.
// Standard SSE line endings are LF, CRLF and CR. A trailing CR is retained until
// the next byte or Finish resolves whether an LF belongs to that terminator;
// otherwise complete blocks are returned immediately, in original byte order.
// UTF-8 is validated once a block is complete, without interpreting its fields.
// An optional validator runs on completed frames before any state is committed.
//
// Errors (including cancellation) return no frames and preserve the entire old
// state, so callers may abort or retry the same input. Prior successful calls'
// output cannot be retracted. Returned frames are caller-owned; only one bounded
// incomplete block is retained between calls. Work is linear in new input plus
// emitted bytes, not the accumulated stream or unfinished block on every call.
func (f *sseFramer) Feed(ctx context.Context, fragment []byte, validator sseFrameValidator) ([]sseFrame, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.maxFrameBytes <= 0 {
		return nil, ErrSSEInvalidBudget
	}
	if f.finished {
		return nil, ErrSSEFinished
	}

	// Scan and build output without mutating retained state. In particular, a
	// later oversized/malformed block must not expose an earlier frame here.
	scan := f.scan
	preambleBytes := f.preambleBytes
	prefix := f.pending
	start := 0
	var frames []sseFrame
	emit := func(end int) error {
		wire := make([]byte, scan.frameBytes)
		copy(wire, prefix)
		copy(wire[len(prefix):], fragment[start:end])
		if !utf8.Valid(wire) {
			return ErrSSEInvalidUTF8
		}
		frames = append(frames, sseFrame{Bytes: wire})
		prefix = nil
		start = end
		scan = sseScanState{}
		return nil
	}

	for i, b := range fragment {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if scan.afterCR {
			scan.afterCR = false
			if b == '\n' {
				if scan.frameBytes == f.maxFrameBytes {
					return nil, ErrSSEFrameTooLarge
				}
				scan.frameBytes++
				if scan.completeCR {
					if err := emit(i + 1); err != nil {
						return nil, err
					}
				}
				continue
			}
			if scan.completeCR {
				if err := emit(i); err != nil {
					return nil, err
				}
			}
		}
		if scan.frameBytes == f.maxFrameBytes {
			return nil, ErrSSEFrameTooLarge
		}
		scan.frameBytes++
		// SSE ignores exactly one leading UTF-8 BOM when interpreting lines.
		// Count and preserve its wire bytes without making a BOM-only line
		// nonempty. A BOM anywhere else is ordinary field content.
		const bom = "\xef\xbb\xbf"
		if preambleBytes < len(bom) {
			if b == bom[preambleBytes] {
				preambleBytes++
				continue
			}
			scan.lineNonempty = preambleBytes != 0
			preambleBytes = len(bom)
		}
		switch b {
		case '\r':
			scan.afterCR = true
			scan.completeCR = !scan.lineNonempty
			scan.lineNonempty = false
		case '\n':
			if !scan.lineNonempty {
				if err := emit(i + 1); err != nil {
					return nil, err
				}
			} else {
				scan.lineNonempty = false
			}
		default:
			scan.lineNonempty = true
		}
	}
	if err := validateSSEFrames(ctx, frames, validator); err != nil {
		return nil, err
	}
	f.retain(prefix, fragment[start:])
	f.preambleBytes = preambleBytes
	f.scan = scan
	return frames, nil
}

// Finish marks explicit transport EOF; the caller must still have a writable
// output path. A final CR can complete a blank-line boundary without an LF.
// Other unfinished blocks, including a single unterminated field line, fail
// explicitly: no bytes are silently discarded and no separator is synthesized.
// Invalid UTF-8 (including a truncated rune) also fails. On any error state is
// unchanged; successful Finish releases pending storage and is idempotent.
// Feed after successful Finish returns ErrSSEFinished. This method is not a
// provider terminal-event recognizer or a host/lifecycle terminal callback.
func (f *sseFramer) Finish(ctx context.Context, validator sseFrameValidator) ([]sseFrame, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.maxFrameBytes <= 0 {
		return nil, ErrSSEInvalidBudget
	}
	if f.finished {
		return nil, nil
	}
	if !utf8.Valid(f.pending) {
		return nil, ErrSSEInvalidUTF8
	}
	if len(f.pending) != 0 && !f.scan.completeCR {
		return nil, ErrSSEIncompleteFrame
	}
	var frames []sseFrame
	if len(f.pending) != 0 {
		frames = []sseFrame{{Bytes: bytes.Clone(f.pending)}}
	}
	if err := validateSSEFrames(ctx, frames, validator); err != nil {
		return nil, err
	}
	clear(f.pending)
	f.pending = nil
	f.scan = sseScanState{}
	f.finished = true
	return frames, nil
}

func validateSSEFrames(ctx context.Context, frames []sseFrame, validator sseFrameValidator) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if validator == nil || len(frames) == 0 {
		return nil
	}
	if err := validator(frames); err != nil {
		return err
	}
	return ctx.Err()
}

// retain commits only after validation. Geometric growth avoids recopying a
// growing incomplete block for every small fragment, with capacity bounded by
// the constructor budget rather than Go append's unbounded capacity rounding.
func (f *sseFramer) retain(prefix, suffix []byte) {
	size := len(prefix) + len(suffix)
	if size == 0 {
		clear(f.pending)
		f.pending = nil
		return
	}
	if cap(f.pending) < size {
		capacity := cap(f.pending)
		capacity = max(size, capacity+min(capacity, f.maxFrameBytes-capacity))
		pending := make([]byte, size, capacity)
		copy(pending, prefix)
		copy(pending[len(prefix):], suffix)
		clear(f.pending)
		f.pending = pending
		return
	}
	pending := f.pending[:size]
	// A nonempty prefix already occupies this buffer at offset zero.
	copy(pending[len(prefix):], suffix)
	if size < len(f.pending) {
		clear(f.pending[size:])
	}
	f.pending = pending
}

// takePending hands over the retained bytes; the framer is dead afterwards.
func (f *sseFramer) takePending() []byte {
	pending := f.pending
	f.pending = nil
	f.scan = sseScanState{}
	return pending
}
