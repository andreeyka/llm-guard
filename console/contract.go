// Package console defines the shared control-plane contract for the proxy and
// CPA portal. It has no dependency on either host or on engine internals.
// All supplied implementations are deliberately unavailable stubs.
package console

import (
	"encoding/json"
	"errors"
)

// SchemaV1 is the only wire schema accepted in Meta.Schema. It versions the
// console DTOs, not the module, the CPA plugin ABI or any SQLite schema.
const SchemaV1 uint32 = 1

// ErrNotImplemented reports an operation the service does not provide.
// ProblemFor maps it to not_implemented (HTTP 501), never to an empty success.
var ErrNotImplemented = errors.New("not implemented")

// Meta versions every top-level request and response, not the SQLite schema.
// Schema zero and unknown major versions must be rejected by implementations.
type Meta struct {
	Schema     uint32 `json:"schema"`
	InstanceID string `json:"instance_id"`
}

// SetMeta replaces the envelope; services stamp their responses with it.
func (m *Meta) SetMeta(v Meta) { *m = v }

// Request is a request that carries nothing but its envelope.
type Request struct{ Meta }

// ListRequest is a request for one page of a listing.
type ListRequest struct {
	Meta
	PageQuery
}

// PageQuery selects one page of a listing. A zero Limit selects the service's
// default page size. Cursor is the opaque Next of the previous page; a cursor
// of another instance or query is invalid.
type PageQuery struct {
	Limit  int    `json:"limit"`
	Cursor string `json:"cursor,omitempty"`
}

// Page is one page of a listing. Next is the cursor of the following page and
// is empty on the last page.
type Page[T any] struct {
	Meta
	Items []T    `json:"items"`
	Next  string `json:"next,omitempty"`
}

// Problem is a wire error, never a raw internal error or stack trace.
type Problem struct {
	File      string `json:"file,omitempty"`
	Detail    string `json:"detail,omitempty"`
	Code      string `json:"code"`
	Message   string `json:"message"`
	Field     string `json:"field,omitempty"`
	Rule      string `json:"rule,omitempty"`
	Retryable bool   `json:"retryable"`
}

const (
	CodeNotImplemented    = "not_implemented"
	CodeUnauthenticated   = "unauthenticated"
	CodeForbidden         = "forbidden"
	CodeConflict          = "conflict"
	CodeInvalid           = "invalid"
	CodeNotFound          = "not_found"
	CodeUnavailable       = "unavailable"
	CodeBudget            = "budget_exceeded"
	CodeUnsupportedSchema = "unsupported_schema"
)

// ErrorResponse is the wire body of a failed operation.
type ErrorResponse struct {
	Meta
	Error Problem `json:"error"`
}

// Mutation uses compare-and-set against the effective version. A missing
// expected version is invalid, including deletes, action changes and reloads.
type Mutation struct {
	Meta
	ExpectedVersion RevisionRef `json:"expected_version"`
}

// RevisionRef is a revision given as a JSON string or integer.
type RevisionRef string

// UnmarshalJSON accepts a JSON string or an integer number; a fractional
// number or any other JSON type is an error.
func (r *RevisionRef) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		*r = RevisionRef(s)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(data, &n); err != nil {
		return err
	}
	if _, err := n.Int64(); err != nil {
		return err
	}
	*r = RevisionRef(n.String())
	return nil
}

// ChangeResult acknowledges a recorded change. Revision is the current policy
// version and AuditID identifies the audit log entry of the change.
type ChangeResult struct {
	Meta
	Revision string `json:"revision"`
	AuditID  string `json:"audit_id"`
}
