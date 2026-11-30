package inspector

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/evaluation"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine/catalog"
)

func newUnavailableEvaluation() *evaluation.Service { return evaluation.New(nil, nil) }

func journalMissing(err error) bool { return errors.Is(err, sql.ErrNoRows) }

var ruleSentinels = []error{
	rulesmgr.ErrPackPreview, rulesmgr.ErrPromotionPreview, rulesmgr.ErrTargetChanged, rulesmgr.ErrPromotionConflict,
	rulesmgr.ErrPromotionTarget, rulesmgr.ErrRemotePromotion, rulesmgr.ErrPromotionReadOnly, rulesmgr.ErrRuleChanged,
	rulesmgr.ErrRuleExists, rulesmgr.ErrRename, rulesmgr.ErrConsoleChanged, rulesmgr.ErrUnknownRule, rulesmgr.ErrNotConsole,
	rulesmgr.ErrRevisionChanged,
}

// ruleError maps rule control errors with the editor's problem text and locators.
func ruleError(err error) (error, bool) {
	known := errors.Is(err, journal.ErrCursor)
	for _, s := range ruleSentinels {
		known = known || errors.Is(err, s)
	}
	var ce *catalog.ConfigError
	var le *catalog.LayerError
	known = known || errors.As(err, &ce) || errors.As(err, &le)
	if !known {
		return nil, false
	}
	if errors.Is(err, journal.ErrCursor) {
		return console.Fail(console.ErrInvalid, "invalid cursor"), true
	}
	if errors.Is(err, rulesmgr.ErrRevisionChanged) {
		return &console.ServiceError{Kind: console.ErrConflict, Message: "Каталог изменился. Обновите данные и повторите."}, true
	}
	p, status := problem(err)
	kind := console.ErrInvalid
	switch status {
	case http.StatusConflict:
		kind = console.ErrConflict
	case http.StatusNotFound:
		kind = console.ErrNotFound
	case http.StatusForbidden:
		kind = console.ErrForbidden
	}
	return &console.ServiceError{Kind: kind, Message: p.Message, Field: p.Field, Rule: p.Rule, File: p.File, Detail: p.Detail}, true
}

// evaluationError maps an engine fault; nil when err is not one.
func evaluationError(err error) error {
	f := evaluation.Fault(err)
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
