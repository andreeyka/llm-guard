package engine

import "context"

// EvaluationKind selects exactly one of the five isolated portal operations.
// Zero is invalid. Evaluation never reloads the engine or publishes/renews history.
type EvaluationKind uint8

const (
	EvaluationInvalid EvaluationKind = iota
	EvaluateReplay
	EvaluateExamples
	EvaluateDraft
	EvaluatePrivateCopy
	EvaluateEditor
)

// EvaluationRequest is a tagged union: exactly the field matching Kind is set.
// Invalid combinations fail. The Policy passed to Evaluate is the primary policy;
// explicit compiled policies avoid full-catalog compilation for each preview.
type EvaluationRequest struct {
	Kind        EvaluationKind
	Replay      *ReplayRequest
	Examples    *ExamplesRequest
	Draft       *DraftRequest
	PrivateCopy *PrivateCopyRequest
	Editor      *EditorRequest
	Capture     CapturePolicy // Explicit authorization for returned finding values.
}

// EvaluationField is a decoded string with the same protocol context as live
// scanning. Path is a JSON pointer; Selector and Role drive rule scopes.
type EvaluationField struct {
	Path, Text, Selector, Role, EndpointID string
	Format                                 Format
	Operation                              Operation
}

// ReplayRequest compares the primary and Against policies on identical fields.
type ReplayRequest struct {
	Against *Policy
	Fields  []EvaluationField
}

// ExamplesRequest checks supplied positive/negative examples against the primary
// policy. RuleID optionally narrows results to a rule, without recompiling it.
type ExamplesRequest struct {
	RuleID string
	Cases  []ExampleCase
}

// ExampleCase declares whether a rule is expected to match a decoded field.
type ExampleCase struct {
	Name      string
	Field     EvaluationField
	WantMatch bool
}

// DraftRequest evaluates a separately compiled draft/alone policy over a corpus
// and compares with the primary current policy. Compile builds Draft beforehand;
// it need not compile the complete builtin catalog for an alone-rule preview.
type DraftRequest struct {
	Draft *Policy
	Cases []EvaluationCase
}

// EvaluationCase is one saved request's fields for draft backtesting.
type EvaluationCase struct {
	ID     string
	Fields []EvaluationField
}

// PrivateCopyRequest scans ALL JSON member names and values (including unknown
// protocol fields) under masking and observe rules, rather than the request
// masking allowlist. Issued aliases in Snapshot do not count as sensitive input.
// ContainsOnly returns a boolean without copying. Otherwise a detached body is
// returned only if no sensitive value was found; sensitive bodies are omitted,
// not partially redacted. Parse/budget failure refuses, never reports "clean".
type PrivateCopyRequest struct {
	Document     Document
	EndpointID   string
	Snapshot     StateSnapshot
	ContainsOnly bool
}

// EditorRequest asks for pattern validation/expansion and template/macro metadata
// from the compiled registries. Empty Pattern requests metadata only.
type EditorRequest struct {
	Pattern                         string
	IncludeTemplates, IncludeMacros bool
}

// FieldEvaluation gives findings and coverage for one explicitly supplied field.
type FieldEvaluation struct {
	Path     string
	Findings []Finding
	Coverage Coverage
}

// ReplayResult preserves ordered results under both pinned policies.
type ReplayResult struct {
	CurrentRevision, AgainstRevision Revision
	Current, Against                 []FieldEvaluation
}

// ExampleResult reports an example's observed match and expectation comparison.
type ExampleResult struct {
	Name            string
	Matched, Passed bool
	Findings        []Finding
}

// BacktestResult compares current and draft findings for one corpus case.
type BacktestResult struct {
	ID             string
	Current, Draft []FieldEvaluation
}

// PrivateCopyResult's Contains is meaningful only if EvaluationResult.Accepted.
type PrivateCopyResult struct {
	Contains bool
	Body     CapturedBody
}

// RegistryEntry describes a named editor template or macro, not a Go heuristic.
type RegistryEntry struct {
	Name, Description, Pattern string
	Examples                   []string
}

// EditorResult includes validation diagnostics safe for authorized rule editors.
type EditorResult struct {
	Valid             bool
	ExpandedPattern   string
	Diagnostics       []string
	Templates, Macros []RegistryEntry
}

// EvaluationResult is accepted only with Accepted=true and Fault=nil. Exactly the
// corresponding result field is populated on success. False Contains/Matched in
// a refused result must never be interpreted as absence of sensitive information.
type EvaluationResult struct {
	Accepted    bool
	Kind        EvaluationKind
	Replay      *ReplayResult
	Examples    []ExampleResult
	Draft       []BacktestResult
	PrivateCopy *PrivateCopyResult
	Editor      *EditorResult
	Fault       *Fault
}

// Evaluate performs isolated, context/budget-bounded analysis for the portal.
// It never exposes live exchange pairs or mutates history. The stub always refuses.
func (e *Engine) Evaluate(context.Context, *Policy, EvaluationRequest) EvaluationResult {
	return EvaluationResult{Fault: notImplemented()}
}
