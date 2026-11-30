package maskcore

import (
	"context"
	"errors"

	"github.com/andreeyka/llm-guard/engine/internal/detect"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/payload"
	"github.com/andreeyka/llm-guard/engine/internal/protocol"
)

// errSensitive stops the walk at the first value the rules would hide.
var errSensitive = errors.New("sensitive value")

// ErrRevealLimit is returned for a body with more text than Reveals reads.
var ErrRevealLimit = errors.New("body exceeds the private copy limit")

// RevealsNothing reports whether a sent JSON body can be kept where no
// originals may be stored: no rule finds anything in it. It reads every
// member name and value, including metadata the request left alone on the
// wire, with the same rules and field context as the request itself. Aliases
// the turn issued are its own output and do not count. A body whose fields
// hold more than limit bytes of text is not read and reveals too much.
func RevealsNothing(ctx context.Context, engine *detect.Engine, body []byte, turn *Turn, limit int) bool {
	found, err := Reveals(ctx, engine, body, turn, limit)
	return err == nil && !found
}

// Reveals is RevealsNothing that tells a finding apart from a failure: a
// body it cannot read, parse or fit in the budget returns an error, never
// "nothing found". A body over limit bytes of text is ErrRevealLimit.
func Reveals(ctx context.Context, engine *detect.Engine, body []byte, turn *Turn, limit int) (bool, error) {
	var reader Turn
	if turn != nil {
		reader = Turn{Endpoint: turn.Endpoint, issued: payload.NewAliasMatcher(turn.AliasForms())}
	}
	var budget domain.WorkBudget
	remaining := limit
	err := protocol.VisitJSON(body, func(f protocol.Field) error {
		if remaining -= len(f.Text); remaining < 0 {
			return ErrRevealLimit
		}
		for _, e := range []*detect.Engine{engine, engine.Observer()} {
			if e == nil {
				continue
			}
			scan, err := reader.read(ctx, e, f, &budget)
			if err != nil {
				return err
			}
			if len(scan.Findings) > 0 {
				return errSensitive
			}
		}
		return nil
	})
	if errors.Is(err, errSensitive) {
		return true, nil
	}
	return false, err
}
