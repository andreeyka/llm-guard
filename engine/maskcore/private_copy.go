package maskcore

import (
	"context"
	"errors"

	"github.com/andreeyka/llm-guard/engine/detect"
	"github.com/andreeyka/llm-guard/engine/domain"
	"github.com/andreeyka/llm-guard/engine/payload"
	"github.com/andreeyka/llm-guard/engine/protocol"
)

// errSensitive stops the walk at the first value the rules would hide.
var errSensitive = errors.New("sensitive value")

// RevealsNothing reports whether a sent JSON body can be kept where no
// originals may be stored: no rule finds anything in it. It reads every
// member name and value, including metadata the request left alone on the
// wire, with the same rules and field context as the request itself. Aliases
// the turn issued are its own output and do not count. A body whose fields
// hold more than limit bytes of text is not read and reveals too much.
func RevealsNothing(ctx context.Context, engine *detect.Engine, body []byte, turn *Turn, limit int) bool {
	var reader Turn
	if turn != nil {
		reader = Turn{Endpoint: turn.Endpoint, issued: payload.NewAliasMatcher(turn.AliasForms())}
	}
	var budget domain.WorkBudget
	remaining := limit
	err := protocol.VisitJSON(body, func(f protocol.Field) error {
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
	return err == nil
}
