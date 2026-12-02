// Package console defines the shared control-plane contract for the proxy and
// CPA portal. It has no dependency on either host or on engine internals.
// All supplied implementations are deliberately unavailable stubs.
package console

import (
	"encoding/json"
	"errors"
	"time"
)

const SchemaV1 uint32 = 1

var ErrNotImplemented = errors.New("not implemented")

// Meta versions every top-level request and response, not the SQLite schema.
// Schema zero and unknown major versions must be rejected by implementations.
type Meta struct {
	Schema     uint32 `json:"schema"`
	InstanceID string `json:"instance_id"`
}

// SetMeta replaces the envelope; services stamp their responses with it.
func (m *Meta) SetMeta(v Meta) { *m = v }

type Request struct{ Meta }
type ListRequest struct {
	Meta
	PageQuery
}

type PageQuery struct {
	Limit  int    `json:"limit"`
	Cursor string `json:"cursor,omitempty"`
}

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

type ErrorResponse struct {
	Meta
	Error Problem `json:"error"`
}

// ChangeNote is caller-controlled. It must never supply the authenticated actor.
type ChangeNote struct {
	Reason string `json:"reason"`
	Label  string `json:"label,omitempty"`
}

// Mutation uses compare-and-set against the effective revision. A missing
// expected revision is invalid, including deletes, action changes and reloads.
type Mutation struct {
	Meta
	ExpectedRevision RevisionRef `json:"expected_revision"`
	Note             ChangeNote  `json:"note"`
}

// RevisionRef is a revision given as a JSON string or integer.
type RevisionRef string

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

type ChangeResult struct {
	Meta
	Revision string `json:"revision"`
	AuditID  string `json:"audit_id"`
}

// Audit is populated by the trusted service from the authenticated context.
type Audit struct {
	ID        string      `json:"id"`
	At        time.Time   `json:"at"`
	Subject   string      `json:"subject"`
	Provider  AccessModel `json:"provider"`
	Note      ChangeNote  `json:"note"`
	Operation Operation   `json:"operation"`
	Remote    string      `json:"remote,omitempty"`
	Outcome   string      `json:"outcome"`
}
