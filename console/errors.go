package console

import (
	"context"
	"errors"
	"net/http"
)

// Sentinel errors of the service layer. Implementations wrap them; transports
// map them to Problem codes with ProblemFor and never expose the wrapped text
// of unexpected internal errors.
var (
	ErrRateLimited       = errors.New("authentication rate limited")
	ErrUnauthenticated   = errors.New("unauthenticated")
	ErrForbidden         = errors.New("forbidden")
	ErrInvalid           = errors.New("invalid request")
	ErrNotFound          = errors.New("not found")
	ErrConflict          = errors.New("conflict")
	ErrUnavailable       = errors.New("unavailable")
	ErrBudget            = errors.New("budget exceeded")
	ErrUnsupportedSchema = errors.New("unsupported schema")
)

// CodeRateLimited is the Problem code of ErrRateLimited (HTTP 429).
// Rate-limited problems are retryable.
const CodeRateLimited = "rate_limited"

// ServiceError carries a safe, user-facing message and locators for a sentinel.
type ServiceError struct {
	Kind    error
	Message string
	Field   string
	Rule    string
	File    string
	Detail  string
}

// Error returns the sentinel text followed by the safe message.
func (e *ServiceError) Error() string { return e.Kind.Error() + ": " + e.Message }

// Unwrap returns the sentinel kind, so errors.Is matches it.
func (e *ServiceError) Unwrap() error { return e.Kind }

// Fail builds a ServiceError of kind with a safe message.
func Fail(kind error, message string) error { return &ServiceError{Kind: kind, Message: message} }

// ProblemFor maps an error to its wire problem and HTTP status as the contract
// prescribes. Unknown errors become a generic unavailable problem.
func ProblemFor(err error) (Problem, int) {
	p := Problem{Code: CodeUnavailable, Message: "service unavailable", Retryable: true}
	status := http.StatusServiceUnavailable
	for _, m := range []struct {
		err    error
		code   string
		status int
	}{
		{ErrNotImplemented, CodeNotImplemented, http.StatusNotImplemented},
		{ErrUnsupportedSchema, CodeUnsupportedSchema, http.StatusBadRequest},
		{ErrInvalid, CodeInvalid, http.StatusBadRequest},
		{ErrRateLimited, CodeRateLimited, http.StatusTooManyRequests},
		{ErrUnauthenticated, CodeUnauthenticated, http.StatusUnauthorized},
		{ErrForbidden, CodeForbidden, http.StatusForbidden},
		{ErrNotFound, CodeNotFound, http.StatusNotFound},
		{ErrConflict, CodeConflict, http.StatusConflict},
		{ErrBudget, CodeBudget, http.StatusUnprocessableEntity},
		{ErrUnavailable, CodeUnavailable, http.StatusServiceUnavailable},
	} {
		if errors.Is(err, m.err) {
			p = Problem{Code: m.code, Message: m.err.Error()}
			status = m.status
			break
		}
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return Problem{Code: CodeUnavailable, Message: "deadline exceeded", Retryable: true}, http.StatusGatewayTimeout
	case errors.Is(err, context.Canceled):
		return Problem{Code: CodeUnavailable, Message: "canceled", Retryable: true}, http.StatusServiceUnavailable
	}
	var se *ServiceError
	if errors.As(err, &se) {
		p.Message, p.Field, p.Rule, p.File, p.Detail = se.Message, se.Field, se.Rule, se.File, se.Detail
	}
	p.Retryable = p.Code == CodeUnavailable || p.Code == CodeRateLimited
	return p, status
}

// CheckMeta enforces the schema and instance of a request: zero or unknown
// schema is unsupported, another instance is forbidden.
func CheckMeta(m Meta, instance string) error {
	if m.Schema != SchemaV1 {
		return ErrUnsupportedSchema
	}
	if m.InstanceID != instance {
		return Fail(ErrForbidden, "request names another console instance")
	}
	return nil
}
