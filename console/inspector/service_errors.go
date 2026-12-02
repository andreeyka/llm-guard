package inspector

import (
	"database/sql"
	"errors"
	"strings"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/engine"
)

func journalMissing(err error) bool { return errors.Is(err, sql.ErrNoRows) }

// evaluationError maps an engine fault; nil when err is not one.
func evaluationError(err error) error {
	var f *engine.Fault
	errors.As(err, &f)
	switch {
	case f == nil:
		return nil
	case f.Code == "not_implemented":
		return &console.ServiceError{Kind: console.ErrNotImplemented, Message: "the engine does not evaluate rules yet"}
	case strings.Contains(f.Code, "budget"):
		return &console.ServiceError{Kind: console.ErrBudget, Message: "evaluation exceeded its work budget"}
	}
	return &console.ServiceError{Kind: console.ErrUnavailable, Message: "evaluation refused"}
}
