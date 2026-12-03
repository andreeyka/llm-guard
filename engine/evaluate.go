package engine

import (
	"bytes"
	"cmp"
	"context"
	"maps"
	"slices"
	"strconv"
	"unicode"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/engine/internal/alias"
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/detect"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/maskcore"
	"github.com/andreeyka/llm-guard/engine/internal/protocol"
	"github.com/andreeyka/llm-guard/engine/internal/ruleset"
)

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
// Invalid combinations fail. The Policy passed to Evaluate is the primary policy
// (nil means the engine's current one); explicit compiled policies avoid
// full-catalog compilation for each preview. Capture authorizes returned text:
// CaptureOriginals returns field and snippet text, and with IncludeFindingValues
// also finding originals. Any other mode returns locations and rules only.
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
// Group classifies an entry within its registry (a check's value/context/recover
// role, an entity type's category); Examples list member names where relevant.
type RegistryEntry struct {
	Name, Description, Pattern, Group string
	Examples                          []string
}

// EditorResult includes validation diagnostics safe for authorized rule editors.
// Templates are the layout grammars (layout.format) with their field roles.
type EditorResult struct {
	Valid                                                            bool
	ExpandedPattern                                                  string
	Diagnostics                                                      []Diagnostic
	Templates, Macros                                                []RegistryEntry
	Checks, Boundaries, Layouts, Structures                          []RegistryEntry
	Categories, Actions, Specificities, Flags, Keywords, EntityTypes []RegistryEntry
	// Tiers (with their rank in Group) and Merges are the overlap
	// precedence vocabularies of Rule.Tier and Rule.Merge.
	Tiers, Merges []RegistryEntry
	CaptureNames  []string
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
// It never exposes live exchange pairs, mutates history, calls the
// Fingerprinter or emits events.
func (e *Engine) Evaluate(ctx context.Context, p *Policy, r EvaluationRequest) EvaluationResult {
	refuse := func(f *Fault) EvaluationResult { return EvaluationResult{Kind: r.Kind, Fault: f} }
	if !e.ready() {
		return refuse(fault(CodeUnavailable, StageEvaluate))
	}
	if p == nil {
		p = e.policy.Load()
	}
	if !p.usable() {
		return refuse(fault(CodeInvalidPolicy, StageEvaluate))
	}
	if err := ctx.Err(); err != nil {
		return refuse(contextFault(StageEvaluate, err))
	}
	set := 0
	for _, present := range []bool{r.Replay != nil, r.Examples != nil, r.Draft != nil, r.PrivateCopy != nil, r.Editor != nil} {
		if present {
			set++
		}
	}
	ev := evaluation{ctx: ctx, primary: p, text: r.Capture.Mode == CaptureOriginals}
	ev.values = ev.text && r.Capture.IncludeFindingValues
	out := EvaluationResult{Kind: r.Kind}
	var f *Fault
	switch {
	case set != 1:
		f = invalid("exactly one request must match the kind")
	case r.Kind == EvaluateReplay && r.Replay != nil:
		out.Replay, f = ev.replay(*r.Replay)
	case r.Kind == EvaluateExamples && r.Examples != nil:
		out.Examples, out.HitExample, f = ev.examples(*r.Examples)
	case r.Kind == EvaluateDraft && r.Draft != nil:
		out.Draft, f = ev.draft(*r.Draft)
	case r.Kind == EvaluatePrivateCopy && r.PrivateCopy != nil:
		out.PrivateCopy, f = ev.privateCopy(*r.PrivateCopy)
	case r.Kind == EvaluateEditor && r.Editor != nil:
		out.Editor, f = ev.editor(*r.Editor)
	default:
		f = invalid("the request does not match the kind")
	}
	if f == nil && ctx.Err() != nil {
		f = contextFault(StageEvaluate, ctx.Err())
	}
	if f != nil {
		return refuse(f)
	}
	out.Accepted = true
	return out
}

func invalid(reason string) *Fault {
	return &Fault{Code: CodeInvalidInput, Stage: StageEvaluate, Reason: reason}
}

// evaluation carries one Evaluate call's context and disclosure.
type evaluation struct {
	ctx          context.Context
	primary      *Policy
	text, values bool
}

// input is a validated document or sample.
type input struct {
	doc      *protocol.RequestDocument
	proto    []byte
	format   Format
	op       Operation
	endpoint string
	sample   *FieldSample
}

func (ev evaluation) document(d Document, endpoint string) (input, *Fault) {
	switch {
	case !d.Format.valid():
		return input{}, invalid("document format")
	case !d.Operation.Valid():
		return input{}, invalid("document operation")
	case !validEndpointID(endpoint):
		return input{}, invalid("endpoint id")
	case uint64(len(d.Body)) > ev.primary.budget.MaxBodyBytes:
		return input{}, fault(CodeBodyLimit, StageEvaluate)
	}
	isProto, mediaOK := parseRequestMedia(d.Format, d.MediaType)
	if !mediaOK {
		return input{}, invalid("document media type")
	}
	if isProto {
		return input{proto: d.Body, format: d.Format, op: d.Operation, endpoint: endpoint}, nil
	}
	doc, err := protocol.PrepareRequestDocument(d.Body)
	if err != nil || (d.Format != JSON && !doc.IsObject()) {
		return input{}, &Fault{Code: CodeUnsupported, Stage: StageEvaluate, Reason: "invalid_document"}
	}
	return input{doc: &doc, format: d.Format, op: d.Operation, endpoint: endpoint}, nil
}

// caseInput validates the Document+EndpointID XOR Sample union.
func (ev evaluation) caseInput(d Document, endpoint string, s *FieldSample) (input, *Fault) {
	if s == nil {
		return ev.document(d, endpoint)
	}
	if d.Format != "" || d.Operation != "" || d.MediaType != "" || d.Body != nil || endpoint != "" {
		return input{}, invalid("a case has either a document or a sample")
	}
	switch s.Mode {
	case ContextualSample:
		if s.Selector != nil {
			return input{}, invalid("a contextual sample has no selector")
		}
	case SelectorOnlySample:
		if s.EndpointID != "" || s.Path != "" || s.Key != "" {
			return input{}, invalid("a selector-only sample has no context")
		}
	default:
		return input{}, invalid("unknown sample mode")
	}
	if !utf8.ValidString(s.Text) || uint64(len(s.Text)) > ev.primary.budget.MaxBodyBytes {
		return input{}, invalid("sample text")
	}
	return input{sample: s}, nil
}

// fields evaluates every field of an input under one policy. Enforced rules
// and, with observe, observer rules each spend their own request budget, as
// in a live exchange. A field that fails reports incomplete coverage; a
// canceled context refuses the whole evaluation.
func (ev evaluation) fields(p *Policy, in input, observe bool) ([]FieldEvaluation, *Fault) {
	if in.sample != nil {
		return ev.sampleField(p, in.sample, observe)
	}
	bodyLen := len(in.proto)
	if in.doc != nil {
		bodyLen = len(in.doc.Body)
	}
	limits := p.work.Limits(bodyLen)
	engines := []*detect.Engine{p.set.Engine}
	if obs := p.set.Engine.Observer(); observe && obs != nil {
		engines = append(engines, obs)
	}
	budgets := make([]*domain.WorkBudget, len(engines))
	for i := range engines {
		budgets[i], _ = domain.NewWorkBudget(limits)
	}
	var out []FieldEvaluation
	visitField := func(f protocol.Field) error {
		fe := FieldEvaluation{Field: ev.field(f.Path, f.Key, string(f.Structure), f.Text, in), Coverage: Coverage{Complete: true, FieldsVisited: 1}}
		if f.Structure != "" {
			fe.Field.SourceParts = spans(f.PartSpans())
		}
		ctx := detect.FieldContext{Endpoint: in.endpoint, Path: f.Path, Key: f.Key, Structure: f.Structure, Immutable: f.Immutable}
		var applied []domain.Finding
		for i, engine := range engines {
			res, err := engine.DetectField(ev.ctx, f.Text, budgets[i], ctx)
			if err != nil {
				if ev.ctx.Err() != nil {
					return ev.ctx.Err()
				}
				fe.Coverage = Coverage{FieldsVisited: 1, Reason: coreFault(StageEvaluate, err).Code}
				break
			}
			if i == 0 {
				applied = res.Findings
			}
			fe.Findings = append(fe.Findings, ev.findings(p, f.Path, f.Text, res.Findings, i == 1, applied)...)
		}
		fe.Coverage.Work = work(budgets[0].Used())
		out = append(out, fe)
		return nil
	}
	var err error
	if in.doc != nil {
		_, err = in.doc.RedactFields(domain.WireFormat(in.format), func(f protocol.Field) ([]domain.BodyEdit, error) {
			return nil, visitField(f)
		})
	} else {
		err = protocol.VisitOTLPProtobuf(domain.WireFormat(in.format), in.proto, visitField)
	}
	if err != nil {
		if ev.ctx.Err() != nil {
			return nil, contextFault(StageEvaluate, ev.ctx.Err())
		}
		return nil, coreFault(StageEvaluate, err)
	}
	return out, nil
}

func (ev evaluation) sampleField(p *Policy, s *FieldSample, observe bool) ([]FieldEvaluation, *Fault) {
	fe := FieldEvaluation{Field: EvaluationField{Path: s.Path, Key: s.Key, EndpointID: s.EndpointID}, Coverage: Coverage{Complete: true, FieldsVisited: 1}}
	if ev.text {
		fe.Field.Text = s.Text
	}
	var selector *catalog.FieldSelector
	if s.Selector != nil {
		selector = &catalog.FieldSelector{Keys: s.Selector.Keys, Structure: domain.Structure(s.Selector.Structure)}
		fe.Field.Structure = s.Selector.Structure
	}
	engines := []*detect.Engine{p.set.Engine}
	if obs := p.set.Engine.Observer(); observe && obs != nil {
		engines = append(engines, obs)
	}
	var applied []domain.Finding
	for i, engine := range engines {
		// Both modes spend the policy budget for a body of the sample's size.
		budget, _ := domain.NewWorkBudget(p.work.Limits(len(s.Text)))
		var res domain.ScanResult
		var err error
		if s.Mode == SelectorOnlySample {
			res, err = engine.DetectSampleWithBudget(ev.ctx, s.Text, selector, budget)
		} else {
			res, err = engine.DetectField(ev.ctx, s.Text, budget, detect.FieldContext{Endpoint: s.EndpointID, Path: s.Path, Key: s.Key})
		}
		if i == 0 {
			fe.Coverage.Work = work(budget.Used())
		}
		if err != nil {
			if ev.ctx.Err() != nil {
				return nil, contextFault(StageEvaluate, ev.ctx.Err())
			}
			fe.Coverage = Coverage{FieldsVisited: 1, Reason: coreFault(StageEvaluate, err).Code, Work: fe.Coverage.Work}
			break
		}
		if i == 0 {
			applied = res.Findings
		}
		fe.Findings = append(fe.Findings, ev.findings(p, s.Path, s.Text, res.Findings, i == 1, applied)...)
	}
	return []FieldEvaluation{fe}, nil
}

func (ev evaluation) field(path, key, structure, text string, in input) EvaluationField {
	f := EvaluationField{Path: path, Key: key, Structure: structure, EndpointID: in.endpoint, Format: in.format, Operation: in.op}
	if ev.text {
		f.Text = text
	}
	return f
}

// findings converts detector findings of one field. Observed findings name
// the first enforced finding that overlaps them.
func (ev evaluation) findings(p *Policy, path, text string, found []domain.Finding, observed bool, applied []domain.Finding) []Finding {
	out := make([]Finding, 0, len(found))
	for _, f := range found {
		span := Span{Start: int(f.Span.Start), End: int(f.Span.End)}
		g := Finding{Direction: "request", Path: path, RuleID: string(f.RuleID), Revision: p.revision, EntityType: string(f.Type), Decoded: &span, Observed: observed}
		if observed {
			for _, a := range applied {
				if a.Span.Start < f.Span.End && f.Span.Start < a.Span.End {
					g.CoveredBy = string(a.RuleID)
					break
				}
			}
		}
		if ev.values {
			g.Original = text[f.Span.Start:f.Span.End]
		}
		out = append(out, g)
	}
	return out
}

func (ev evaluation) replay(r ReplayRequest) (*ReplayResult, *Fault) {
	if !r.Against.usable() {
		return nil, invalid("replay needs a compiled policy to compare")
	}
	in, f := ev.document(r.Document, r.EndpointID)
	if f != nil {
		return nil, f
	}
	out := &ReplayResult{CurrentRevision: ev.primary.revision, AgainstRevision: r.Against.revision}
	if out.Current, f = ev.fields(ev.primary, in, r.IncludeObserve); f != nil {
		return nil, f
	}
	if out.Against, f = ev.fields(r.Against, in, r.IncludeObserve); f != nil {
		return nil, f
	}
	return out, nil
}

func (ev evaluation) examples(r ExamplesRequest) ([]ExampleResult, *HitExampleResult, *Fault) {
	if (len(r.Cases) > 0) == (r.Hit != nil) {
		return nil, nil, invalid("examples need either cases or a hit")
	}
	if r.Hit != nil {
		hit, f := ev.hitExample(*r.Hit)
		return nil, hit, f
	}
	out := make([]ExampleResult, 0, len(r.Cases))
	for _, c := range r.Cases {
		if err := ev.ctx.Err(); err != nil {
			return nil, nil, contextFault(StageEvaluate, err)
		}
		in, f := ev.caseInput(c.Document, c.EndpointID, c.Sample)
		if f != nil {
			return nil, nil, f
		}
		fields, f := ev.fields(ev.primary, in, true)
		if f != nil {
			return nil, nil, f
		}
		res := ExampleResult{Name: c.Name}
		for _, fe := range fields {
			if !fe.Coverage.Complete {
				return nil, nil, &Fault{Code: cmp.Or(fe.Coverage.Reason, CodeWorkBudget), Stage: StageEvaluate, Reason: fe.Coverage.Reason}
			}
			for _, finding := range fe.Findings {
				if r.RuleID == "" || finding.RuleID == r.RuleID {
					res.Findings = append(res.Findings, finding)
				}
			}
		}
		res.Matched = len(res.Findings) > 0
		res.Passed = res.Matched == c.WantMatch
		out = append(out, res)
	}
	return out, nil, nil
}

func (ev evaluation) draft(r DraftRequest) ([]BacktestResult, *Fault) {
	if !r.Draft.usable() || len(r.Cases) == 0 {
		return nil, invalid("a draft needs a compiled policy and cases")
	}
	out := make([]BacktestResult, 0, len(r.Cases))
	for _, c := range r.Cases {
		if err := ev.ctx.Err(); err != nil {
			return nil, contextFault(StageEvaluate, err)
		}
		in, f := ev.caseInput(c.Document, c.EndpointID, c.Sample)
		if f != nil {
			return nil, f
		}
		res := BacktestResult{ID: c.ID}
		if res.Current, f = ev.fields(ev.primary, in, true); f != nil {
			return nil, f
		}
		if res.Draft, f = ev.fields(r.Draft, in, true); f != nil {
			return nil, f
		}
		out = append(out, res)
	}
	return out, nil
}

func (ev evaluation) privateCopy(r PrivateCopyRequest) (*PrivateCopyResult, *Fault) {
	in, f := ev.document(r.Document, r.EndpointID)
	if f != nil {
		return nil, f
	}
	if in.doc == nil {
		return nil, invalid("private copy requires JSON")
	}
	snap, err := coreSnapshot(r.Snapshot)
	if err != nil {
		return nil, invalid("snapshot")
	}
	turn := maskcore.Turn{Endpoint: in.endpoint, Snapshot: snap}
	body := r.Document.Body
	found, err := maskcore.Reveals(ev.ctx, ev.primary.set.Engine, body, &turn, len(body)+1, ev.primary.work.Limits(len(body)))
	if err != nil {
		if ev.ctx.Err() != nil {
			return nil, contextFault(StageEvaluate, ev.ctx.Err())
		}
		return nil, coreFault(StageEvaluate, err)
	}
	out := &PrivateCopyResult{Contains: found, Body: CapturedBody{TotalBytes: uint64(len(body)), TotalBytesKnown: true}}
	if !found && !r.ContainsOnly {
		out.Body.Body, out.Body.Available = bytes.Clone(body), true
	}
	return out, nil
}

// snippetLimit caps hit snippets whatever ContextBytes asks for.
const snippetLimit = 64 << 10

// hitExample extracts a rule example around one decoded hit. It starts from
// the rule's own match that contains the hit and widens context only while
// the rule still finds exactly that span, never reaching into another rule's
// finding. A rule whose pattern no longer compiles falls back to the word
// around the hit. The original text is returned only under CaptureOriginals.
func (ev evaluation) hitExample(r HitExampleRequest) (*HitExampleResult, *Fault) {
	in, f := ev.document(r.Document, r.EndpointID)
	if f != nil {
		return nil, f
	}
	if in.doc == nil {
		return nil, invalid("hit example requires JSON")
	}
	if r.Path == "" || r.ContextBytes == 0 || r.Hit.Start < 0 || r.Hit.End <= r.Hit.Start {
		return nil, invalid("hit coordinates")
	}
	limit := int(min(r.ContextBytes, snippetLimit))
	rule, f := ev.hitRule(r)
	if f != nil {
		return nil, f
	}
	var field *protocol.Field
	_, err := in.doc.RedactFields(domain.WireFormat(in.format), func(f protocol.Field) ([]domain.BodyEdit, error) {
		if f.Path == r.Path && f.Structure == "" {
			if field != nil {
				return nil, errAmbiguous
			}
			field = &f
		}
		return nil, nil
	})
	if err != nil || field == nil {
		return nil, invalid("hit path")
	}
	text := field.Text
	start, end := r.Hit.Start, r.Hit.End
	if end > len(text) || !utf8.ValidString(text[start:end]) || !boundary(text, start) || !boundary(text, end) || end-start > limit {
		return nil, invalid("hit span")
	}
	budget, _ := domain.NewWorkBudget(ev.primary.work.Limits(len(text)))
	found, err := ev.primary.set.Engine.DetectField(ev.ctx, text, budget, detect.FieldContext{Endpoint: in.endpoint, Path: field.Path, Key: field.Key, Immutable: field.Immutable})
	if err != nil {
		return nil, coreFault(StageEvaluate, err)
	}
	var others []domain.Finding
	for _, o := range found.Findings {
		if o.RuleID != rule.ID || int(o.Span.Start) != start || int(o.Span.End) != end {
			others = append(others, o)
		}
	}
	snippet, at, ok := compoundSnippet(ev.ctx, text, start, end, others, rule, limit, ev.primary.work.Limits(len(text)))
	if !ok {
		return nil, &Fault{Code: CodeInvalidInput, Stage: StageEvaluate, Reason: "no example within the context limit"}
	}
	out := &HitExampleResult{Hit: Span{Start: start - at, End: end - at}, Field: ev.field(field.Path, field.Key, "", "", in)}
	if ev.text {
		out.Available, out.Text = true, snippet
	}
	return out, nil
}

type ambiguousError struct{}

func (ambiguousError) Error() string { return "ambiguous path" }

var errAmbiguous error = ambiguousError{}

func boundary(s string, i int) bool { return i == len(s) || utf8.RuneStart(s[i]) }

// hitRule is the rule that produced the hit: an isolated historical YAML
// rule, or the compiled rule of the primary policy.
func (ev evaluation) hitRule(r HitExampleRequest) (catalog.Rule, *Fault) {
	if uint64(len(r.RuleYAML)) > ev.primary.budget.MaxBodyBytes {
		return catalog.Rule{}, invalid("rule yaml exceeds the body limit")
	}
	if len(r.RuleYAML) > 0 {
		rule, err := catalog.DecodeRule(r.RuleYAML)
		if err != nil {
			return catalog.Rule{}, &Fault{Code: CodeInvalidInput, Stage: StageEvaluate, Reason: "rule yaml", Diagnostics: diagnostics(err)}
		}
		if r.RuleID != "" && string(rule.ID) != r.RuleID {
			return catalog.Rule{}, invalid("rule yaml names another rule")
		}
		return rule, nil
	}
	rule, ok := ev.primary.set.Rule(domain.RuleID(r.RuleID))
	if !ok {
		return catalog.Rule{}, invalid("unknown rule")
	}
	return rule, nil
}

// compoundSnippet returns a snippet containing [start,end) and its offset in
// text. A layout that hides the whole value needs no context at all. Other
// findings bound the context; one of another rule overlapping the match
// beyond the hit would expose more sensitive bytes and refuses.
func compoundSnippet(ctx context.Context, text string, start, end int, others []domain.Finding, rule catalog.Rule, limit int, limits domain.WorkLimits) (string, int, bool) {
	layout := rule.Layout
	if layout.Format == "" && len(layout.Parts) == 1 && layout.Parts[0].Hide != nil && layout.Parts[0].Hide.Capture == catalog.CaptureValue {
		return text[start:end], start, true
	}
	re, err := detect.CompilePattern(rule)
	if err != nil {
		return wordSnippet(text, start, end, others, rule.ID, limit)
	}
	rule.Action = domain.Enforce
	rule.Examples = nil
	engine, err := detect.New(catalog.Catalog{Rules: []catalog.Rule{rule}})
	if err != nil {
		return "", 0, false
	}
	// A match containing the hit and fitting limit lies entirely in this
	// window. Do not collect unrelated matches across the whole field.
	winStart, winEnd := max(0, end-limit), min(len(text), start+limit)
	for winStart > 0 && !utf8.RuneStart(text[winStart]) {
		winStart--
	}
	for winEnd < len(text) && !utf8.RuneStart(text[winEnd]) {
		winEnd++
	}
	// Keep one surrounding rune so anchors and word boundaries inside the
	// eligible window see the original field context. A match covering the hit
	// and reaching an artificial edge exceeds limit and is rejected below.
	if winStart > 0 {
		_, size := utf8.DecodeLastRuneInString(text[:winStart])
		winStart -= size
	}
	if winEnd < len(text) {
		_, size := utf8.DecodeRuneInString(text[winEnd:])
		winEnd += size
	}
	if ctx.Err() != nil {
		return "", 0, false
	}
	for _, span := range re.FindAllStringIndex(text[winStart:winEnd], -1) {
		ms, me := winStart+span[0], winStart+span[1]
		if ms > start || end > me || me-ms > limit {
			continue
		}
		lo, hi := 0, len(text)
		for _, o := range others {
			switch s, e := int(o.Span.Start), int(o.Span.End); {
			case e <= ms:
				lo = max(lo, e)
			case s >= me:
				hi = min(hi, s)
			case o.RuleID != rule.ID && (s < start || e > end):
				return "", 0, false
			}
		}
		remaining := limit - (me - ms)
		for _, radius := range []int{0, 16, 64, 256, 1024, limit} {
			before := min(ms-lo, radius, remaining/2)
			after := min(hi-me, radius, remaining-before)
			before = min(ms-lo, radius, remaining-after)
			left, right := ms-before, me+after
			for left < ms && !utf8.RuneStart(text[left]) {
				left++
			}
			for right > me && right < len(text) && !utf8.RuneStart(text[right]) {
				right--
			}
			sample := text[left:right]
			budget, _ := domain.NewWorkBudget(limits)
			res, err := engine.DetectSampleWithBudget(ctx, sample, rule.Field, budget)
			if err != nil {
				return "", 0, false
			}
			if slices.ContainsFunc(res.Findings, func(f domain.Finding) bool {
				return int(f.Span.Start)+left == start && int(f.Span.End)+left == end
			}) {
				return sample, left, true
			}
			if left == lo && right == hi {
				break
			}
		}
		break
	}
	return "", 0, false
}

// wordSnippet is the whitespace-delimited word around the hit, never
// reaching into a finding of another rule.
func wordSnippet(text string, start, end int, others []domain.Finding, rule domain.RuleID, limit int) (string, int, bool) {
	left, right := start, end
	for left > 0 {
		r, n := utf8.DecodeLastRuneInString(text[:left])
		if unicode.IsSpace(r) || right-left+n > limit {
			break
		}
		left -= n
	}
	for right < len(text) {
		r, n := utf8.DecodeRuneInString(text[right:])
		if unicode.IsSpace(r) || right-left+n > limit {
			break
		}
		right += n
	}
	for _, o := range others {
		if o.RuleID == rule {
			continue
		}
		switch s, e := int(o.Span.Start), int(o.Span.End); {
		case e <= start:
			left = max(left, e)
		case s >= end:
			right = min(right, s)
		default:
			return "", 0, false
		}
	}
	return text[left:right], left, true
}

func (ev evaluation) editor(r EditorRequest) (*EditorResult, *Fault) {
	if uint64(len(r.RuleYAML)) > ev.primary.budget.MaxBodyBytes {
		return nil, invalid("rule yaml exceeds the body limit")
	}
	out := &EditorResult{}
	if r.IncludeRegistries {
		registries(out)
	}
	if len(bytes.TrimSpace(r.RuleYAML)) == 0 {
		return out, nil
	}
	rule, err := catalog.DecodeRule(r.RuleYAML)
	if err == nil {
		// Datasets come from the running catalog.
		rule, err = ev.primary.set.Catalog.WithDatasets(rule)
	}
	if err == nil {
		_, err = alias.Compile([]catalog.Rule{rule})
	}
	if err == nil {
		if re, perr := detect.CompilePattern(rule); perr == nil {
			out.ExpandedPattern = re.String()
			for i, name := range re.SubexpNames() {
				if i > 0 && name != "" && !slices.Contains(out.CaptureNames, name) {
					out.CaptureNames = append(out.CaptureNames, name)
				}
			}
		}
		solo := rule
		solo.Action, solo.Examples = domain.Enforce, nil
		if _, err = detect.New(catalog.Catalog{Rules: []catalog.Rule{solo}}); err == nil {
			err = ruleset.RunExamplesWithin(ev.ctx, rule, ev.primary.work.Ceiling(), ev.primary.set.Catalog.Exceptions...)
		}
	}
	if err != nil {
		out.Diagnostics = diagnostics(err)
		if out.Diagnostics[0].Code == "invalid_rules" {
			out.Diagnostics[0].Code = "invalid_rule"
			out.Diagnostics[0].Message = "the rule could not be read"
		}
		return out, nil
	}
	out.Valid = true
	return out, nil
}

// registries fills every named vocabulary the rule editor offers.
func registries(out *EditorResult) {
	for _, m := range detect.Macros() {
		out.Macros = append(out.Macros, RegistryEntry{Name: m.Name, Description: m.Description, Pattern: "{{" + m.Name + "}}"})
	}
	for _, c := range catalog.Checks() {
		out.Checks = append(out.Checks, RegistryEntry{Name: string(c.ID), Description: c.ID.Description(), Group: string(c.Group)})
	}
	for _, b := range catalog.Boundaries() {
		out.Boundaries = append(out.Boundaries, RegistryEntry{Name: string(b), Description: b.Description()})
	}
	for _, name := range slices.Sorted(maps.Keys(catalog.LayoutFormatFields)) {
		roles := catalog.LayoutFormatFields[name]
		entry := RegistryEntry{Name: name, Description: "layout grammar", Examples: slices.Clone(roles)}
		out.Templates = append(out.Templates, entry)
		out.Layouts = append(out.Layouts, entry)
	}
	for _, s := range domain.Structures() {
		out.Structures = append(out.Structures, RegistryEntry{Name: string(s), Description: s.Description()})
	}
	for _, c := range []domain.Category{domain.CategoryPII, domain.CategorySecrets} {
		out.Categories = append(out.Categories, RegistryEntry{Name: string(c), Description: c.Description()})
	}
	for _, a := range []domain.RuleAction{domain.Enforce, domain.Observe, domain.Disabled} {
		out.Actions = append(out.Actions, RegistryEntry{Name: string(a), Description: a.Description()})
	}
	for _, s := range catalog.Specificities() {
		out.Specificities = append(out.Specificities, RegistryEntry{Name: string(s), Description: s.Description()})
	}
	for _, t := range catalog.Tiers() {
		out.Tiers = append(out.Tiers, RegistryEntry{Name: string(t), Description: t.Description(), Group: strconv.Itoa(t.Rank())})
	}
	for _, m := range catalog.MergePolicies() {
		out.Merges = append(out.Merges, RegistryEntry{Name: string(m), Description: m.Description()})
	}
	for _, f := range catalog.RegexFlags() {
		out.Flags = append(out.Flags, RegistryEntry{Name: string(f), Description: f.Description()})
	}
	for _, k := range catalog.KeywordBoundaries() {
		out.Keywords = append(out.Keywords, RegistryEntry{Name: string(k), Description: k.Description()})
	}
	for _, t := range domain.EntityTypes() {
		out.EntityTypes = append(out.EntityTypes, RegistryEntry{Name: string(t), Description: t.Description(), Group: string(t.Category())})
	}
}
