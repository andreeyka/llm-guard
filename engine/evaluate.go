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

// SampleMode distinguishes explicit context from legacy selector-only evaluation.
// Unknown values refuse. No mode fabricates a protocol document around sample text.
type SampleMode uint8

const (
	ContextualSample   SampleMode = iota // Apply scope literally using EndpointID/Path/Key.
	SelectorOnlySample                   // Legacy DetectSample: apply selector, bypass contextual scope.
)

// SampleSelector is the named rule's field selector, not an HTTP context. As in
// legacy DetectSample, its first key and Structure describe the sample; nil reads
// plain text. Control supplies the selector from the same pinned rule source.
type SampleSelector struct {
	Keys      []string
	Structure string
}

// FieldSample is explicitly supplied free text, including an empty text sample.
// ContextualSample uses EndpointID/Path/Key literally, without inferring omitted
// values, and requires Selector=nil. SelectorOnlySample requires all three context
// strings empty and uses Selector instead; it bypasses contextual scope filters,
// not rule checks/boundaries or budgets. This represents legacy editor examples,
// not production coverage and not structured JSON assembly (use Document for that).
type FieldSample struct {
	Text, EndpointID, Path, Key string
	Mode                        SampleMode
	Selector                    *SampleSelector
}

// EvaluationField is OUTPUT from the engine walker or explicit FieldSample.
// Path uses the protocol walker's journal path syntax. Key is the JSON member name;
// Structure identifies an assembled numeric structure (geo_point, geo_bbox, ...).
// Text is returned only when Capture authorizes original values. SourceParts
// retains all contributing spans of structured fields; Text alone is not its model.
type EvaluationField struct {
	Path, Text, Key, Structure, EndpointID string
	SourceParts                            []Span
	Format                                 Format
	Operation                              Operation
}

// ReplayRequest walks Document inside the engine and compares both policies on
// identical fields, including structured numeric values. IncludeObserve includes
// both policies' observer rules, preserving Observed/CoveredBy on findings.
type ReplayRequest struct {
	Against        *Policy
	Document       Document
	EndpointID     string
	IncludeObserve bool
}

// ExamplesRequest checks supplied positive/negative examples against the primary
// policy. RuleID optionally narrows results to a rule, without recompiling it.
// Exactly one of nonempty Cases or Hit is required. Hit derives a journal example
// with context, so examples remain one of the five top-level operations.
type ExamplesRequest struct {
	RuleID string
	Cases  []ExampleCase
	Hit    *HitExampleRequest
}

// ExampleCase declares whether a rule is expected to match. Exactly one input is
// allowed: Document with nonempty Format/Operation and EndpointID, or Sample with
// a zero Document and empty outer EndpointID. A nonnil Sample permits empty text.
type ExampleCase struct {
	Name       string
	Document   Document
	EndpointID string
	WantMatch  bool
	Sample     *FieldSample
}

// DraftRequest evaluates a separately compiled draft/alone policy over a corpus
// and compares with the primary current policy. Compile builds Draft beforehand;
// it need not compile the complete builtin catalog for an alone-rule preview.
type DraftRequest struct {
	Draft *Policy
	Cases []EvaluationCase
}

// EvaluationCase is one saved request or explicit editor sample. Its input union
// follows ExampleCase: Document+EndpointID XOR Sample. Draft's Current and Draft
// evaluate the same input and mode; selector-only results never claim HTTP scope.
type EvaluationCase struct {
	ID         string
	Document   Document
	EndpointID string
	Sample     *FieldSample
}

// HitExampleRequest extracts a snippet around a journal finding. Hit is a decoded
// field byte span at Path, not a wire-body offset. The engine validates the path,
// span and rule, expands context up to ContextBytes without including other
// findings, and supports structured fields through its walker. RuleYAML optionally
// supplies an isolated draft rule (with flags/macros); otherwise RuleID selects a
// compiled rule. Invalid/ambiguous source coordinates refuse rather than guess.
type HitExampleRequest struct {
	Document                 Document
	EndpointID, Path, RuleID string
	Hit                      Span
	ContextBytes             uint64
	RuleYAML                 []byte
}

// HitExampleResult is a privacy-filtered, bounded snippet and its decoded hit span.
// Available=false means capture policy withheld it, not that no match exists.
type HitExampleResult struct {
	Available bool
	Text      string
	Hit       Span
	Field     EvaluationField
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

// EditorRequest validates a complete YAML rule (flags, macros, selectors and
// registries included). Empty RuleYAML requests metadata only. IncludeRegistries
// returns every registry needed by the editor, not only macro names.
type EditorRequest struct {
	RuleYAML          []byte
	IncludeRegistries bool
}

// FieldEvaluation gives findings and coverage for one internally extracted field.
type FieldEvaluation struct {
	Field    EvaluationField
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
	Valid                                                            bool
	ExpandedPattern                                                  string
	Diagnostics                                                      []Diagnostic
	Templates, Macros                                                []RegistryEntry
	Checks, Boundaries, Layouts, Structures                          []RegistryEntry
	Categories, Actions, Specificities, Flags, Keywords, EntityTypes []RegistryEntry
	CaptureNames                                                     []string
}

// EvaluationResult is accepted only with Accepted=true and Fault=nil. Exactly the
// corresponding result field is populated on success. False Contains/Matched in
// a refused result must never be interpreted as absence of sensitive information.
type EvaluationResult struct {
	Accepted    bool
	Kind        EvaluationKind
	Replay      *ReplayResult
	Examples    []ExampleResult
	HitExample  *HitExampleResult // EvaluateExamples with ExamplesRequest.Hit.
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
