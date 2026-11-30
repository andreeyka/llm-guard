package guard

import (
	"context"
	"errors"

	"github.com/andreeyka/llm-guard/engine/detect"
	"github.com/andreeyka/llm-guard/engine/domain"
	"github.com/andreeyka/llm-guard/engine/payload"
	"github.com/andreeyka/llm-guard/engine/protocol"
	"llm-guard/internal/journal"
)

// errSensitive stops the walk at the first value the rules would hide.
var errSensitive = errors.New("sensitive value")

// privateCopy keeps a sent body in a journal that stores no originals only
// when no rule finds anything in it. It reads every member name and value,
// including metadata the request left alone on the wire, with the same rules
// and field context as the request itself. Aliases the turn issued are its
// own output and do not count.
func privateCopy(ctx context.Context, engine *detect.Engine, b journal.Body, turn *Turn) journal.Body {
	if !b.Available || b.Truncated {
		return journal.Body{}
	}
	var reader Turn
	if turn != nil {
		reader = Turn{endpoint: turn.endpoint, issued: payload.NewAliasMatcher(turn.AliasForms())}
	}
	var budget domain.WorkBudget
	remaining := 2 * journal.BodyLimit
	err := protocol.VisitJSON([]byte(b.Text), func(f protocol.Field) error {
		if remaining -= len(f.Text); remaining < 0 {
			return errSensitive
		}
		for _, e := range []*detect.Engine{engine, engine.Observer()} {
			if e == nil {
				continue
			}
			scan, err := reader.read(ctx, e, domain.Redact, f, &budget)
			if err != nil {
				return err
			}
			if len(scan.Findings) > 0 {
				return errSensitive
			}
		}
		return nil
	})
	if err != nil {
		return journal.Body{}
	}
	return b
}
