package inspector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/rulehistory"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/engine/rules"
)

// Evaluation ceilings of the contract; requests may only lower them.
const (
	draftTimeout    = 5 * time.Second
	backtestTimeout = 20 * time.Second
	maxExampleBytes = 4096
	maxExampleCount = 50
)

// withoutExamples removes rule examples, which may hold real values, from a
// read-only view of a rule source. A source that is not a rule mapping is
// withheld entirely rather than shown unfiltered.
func withoutExamples(source string) string {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(source), &doc); err != nil || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return ""
	}
	m := doc.Content[0]
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == "examples" {
			m.Content = append(m.Content[:i], m.Content[i+2:]...)
			break
		}
	}
	out, err := yaml.Marshal(m)
	if err != nil {
		return ""
	}
	return string(out)
}

func hasExamples(source string) bool {
	var rule map[string]any
	if yaml.Unmarshal([]byte(source), &rule) != nil {
		return true
	}
	_, ok := rule["examples"]
	return ok
}

// visibleSourceVersion withholds hashes of private or unavailable sources.
// Exception lists are not rule mappings and therefore fail closed in hasExamples.
func visibleSourceVersion(version, source string, revealed bool) string {
	if !revealed && (source == "" || hasExamples(source)) {
		return ""
	}
	return version
}

func modelJSON(source string) json.RawMessage {
	m, err := ruleModel(source)
	if err != nil {
		return nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil
	}
	return b
}

func (s *Services) requireControl() error {
	if s.h.control == nil {
		return console.Fail(console.ErrNotFound, "rule control is not enabled")
	}
	return nil
}

func (s *Services) revision() string {
	if s.h.snapshot == nil {
		return ""
	}
	return s.h.snapshot().Revision
}

// policy is the compiled catalog in service, or nil (the engine's own) when
// the wiring has no catalog.
func (s *Services) policy(ctx context.Context) (*engine.Policy, error) {
	if s.h.snapshot == nil {
		return nil, nil
	}
	snap := s.h.snapshot()
	return s.h.eval.Policy(ctx, snap.Revision, snap.Spec())
}

// mutation checks a change request and returns the audit for rule control:
// the authenticated subject, the caller's reason and the CAS revision.
// applied is what a mutation actually did: the audit ID recorded with it and
// the revision it published, reported by rule control under its lock.
type applied struct {
	id, revision string
}

// mutation checks a change request and returns the audit for rule control:
// the authenticated principal, the caller's label and reason kept apart from
// it, the operation, the audit ID and the CAS revision.
func (s *Services) mutation(ctx context.Context, m console.Mutation, op console.Operation, extra ...console.Scope) (rulesmgr.Audit, *applied, error) {
	p, err := s.authorize(ctx, m.Meta, op, extra...)
	if err != nil {
		return rulesmgr.Audit{}, nil, err
	}
	if err := s.requireControl(); err != nil {
		return rulesmgr.Audit{}, nil, err
	}
	if m.ExpectedRevision == "" {
		return rulesmgr.Audit{}, nil, &console.ServiceError{Kind: console.ErrInvalid, Field: "expected_revision", Message: "expected_revision is required"}
	}
	if utf8.RuneCountInString(m.Note.Reason) > 500 || utf8.RuneCountInString(m.Note.Label) > 64 {
		return rulesmgr.Audit{}, nil, &console.ServiceError{Kind: console.ErrInvalid, Field: "note", Message: "note too long"}
	}
	a := &applied{id: auditID()}
	return rulesmgr.Audit{Principal: principalName(p), Actor: strings.TrimSpace(m.Note.Label), Reason: strings.TrimSpace(m.Note.Reason),
		Remote: console.RemoteAddress(ctx), ID: a.id, Operation: string(op), ExpectedRevision: m.ExpectedRevision, Applied: &a.revision}, a, nil
}

// principalName is how a verified identity is stored: "model:subject".
func principalName(p console.Principal) string { return string(p.Model) + ":" + p.Subject }

func (s *Services) changed(a *applied) console.ChangeResult {
	rev := a.revision
	if rev == "" {
		// The operation published no new catalog (a no-op or a change kept
		// outside it); the catalog in service is the one it was checked against.
		rev = s.revision()
	}
	return console.ChangeResult{Meta: s.meta(), Revision: rev, AuditID: a.id}
}

func (s *Services) Catalog(ctx context.Context, req console.Request) (console.Catalog, error) {
	p, err := s.authorize(ctx, req.Meta, console.OpRulesCatalog)
	if err != nil {
		return console.Catalog{}, err
	}
	rows, err := s.h.reader.Rules(ctx)
	if err != nil {
		return console.Catalog{}, mapped(err)
	}
	out := console.Catalog{Meta: s.meta(), Revision: s.revision(), Rules: make([]console.Rule, 0, len(rows))}
	for _, r := range rows {
		if !r.Active {
			r.Revision = visiblePolicyRevision(r.Revision, has(p, console.ScopeReveal))
		}
		rule := console.Rule{ID: r.ID, Revision: r.Revision, Version: r.Version, Title: r.Title, Category: r.Category,
			Scope: console.RuleScope{Endpoints: nonNil(r.Scope.Endpoints), Paths: nonNil(r.Scope.Paths), ExcludePaths: nonNil(r.Scope.ExcludePaths)},
			Tags:  nonNil(r.Tags), Types: nonNil(r.Types), Pack: r.Pack, Set: r.Set, File: r.File,
			Action: console.RuleAction(r.Action), Configured: console.RuleAction(cmpOr(r.Configured, r.Action)), Active: r.Active, Expires: r.Expires,
			Count: int64(r.Count), LastFlow: r.LastFlow, LastHit: r.LastHit, LastSeen: r.LastSeen}
		switch {
		case r.Set != "" && r.File == "":
			rule.Source = "builtin"
		case r.Pack != "":
			rule.Source = "pack"
		case r.File == rulesmgr.RulesFile:
			rule.Source = "console"
		default:
			rule.Source = "project"
		}
		out.Rules = append(out.Rules, rule)
	}
	return out, nil
}

func entries(opts []option) []console.RegistryEntry {
	out := make([]console.RegistryEntry, 0, len(opts))
	for _, o := range opts {
		out = append(out, console.RegistryEntry{Name: o.ID, Group: o.Group, Category: o.Category, Description: o.Description, Examples: []string{}})
	}
	return out
}

func (s *Services) Schema(ctx context.Context, req console.Request) (console.RegistrySchema, error) {
	if _, err := s.authorize(ctx, req.Meta, console.OpRulesSchema); err != nil {
		return console.RegistrySchema{}, err
	}
	if err := s.requireControl(); err != nil {
		return console.RegistrySchema{}, err
	}
	sc, err := s.h.schema(ctx)
	if err != nil {
		return console.RegistrySchema{}, mapped(err)
	}
	templates := make([]console.RegistryEntry, 0, len(sc.Formats))
	for _, name := range slices.Sorted(maps.Keys(sc.Formats)) {
		templates = append(templates, console.RegistryEntry{Name: name, Description: "layout grammar", Examples: sc.Formats[name]})
	}
	return console.RegistrySchema{Meta: s.meta(), Revision: s.revision(), Templates: templates, Layouts: templates,
		Checks: entries(sc.Checks), Boundaries: entries(sc.Boundaries), Macros: entries(sc.Macros), Structures: entries(sc.Structures),
		Categories: entries(sc.Categories), Actions: entries(sc.Actions), EntityTypes: entries(sc.Types), Specificities: entries(sc.Specificity),
		Flags: entries(sc.Flags), Keywords: entries(sc.Keywords), Endpoints: sc.Endpoints, Formats: sc.Formats, RulesFile: sc.RulesFile}, nil
}

func (s *Services) Source(ctx context.Context, req console.RuleRequest) (console.RuleSource, error) {
	p, err := s.authorize(ctx, req.Meta, console.OpRulesSource)
	if err != nil {
		return console.RuleSource{}, err
	}
	if err := s.requireControl(); err != nil {
		return console.RuleSource{}, err
	}
	src, err := s.h.control.Source(rules.RuleID(req.Rule))
	if err != nil {
		return console.RuleSource{}, mapped(err)
	}
	out := console.RuleSource{Meta: s.meta(), Rule: src.ID, Revision: s.revision(), Version: src.Version, YAML: src.YAML, BaseYAML: src.BaseYAML,
		Patch: src.Patch, Editable: src.Editable && has(p, console.ScopeEdit), Console: src.Console, Pack: src.Pack, Set: src.Set, File: src.File, Source: "control"}
	if !has(p, console.ScopeReveal) {
		// A read view: examples are withheld, and saving it back is refused.
		out.Version = visibleSourceVersion(src.Version, src.YAML, false)
		out.YAML, out.BaseYAML, out.Patch, out.Editable = withoutExamples(src.YAML), withoutExamples(src.BaseYAML), "", false
	}
	out.Model = modelJSON(out.YAML)
	return out, nil
}

func problemsOf(err error) []console.Problem {
	if err == nil {
		return []console.Problem{}
	}
	p, _ := console.ProblemFor(mapped(err))
	return []console.Problem{p}
}

// Validate compiles the draft against the catalog without publishing it and
// asks the engine's editor for diagnostics and capture names.
func (s *Services) Validate(ctx context.Context, req console.DraftRequest) (console.Validation, error) {
	if _, err := s.authorize(ctx, req.Meta, console.OpRulesValidate); err != nil {
		return console.Validation{}, err
	}
	if err := s.requireControl(); err != nil {
		return console.Validation{}, err
	}
	_, v, err := s.validate(ctx, req)
	return v, err
}

func (s *Services) validate(ctx context.Context, req console.DraftRequest) (*rulesmgr.Draft, console.Validation, error) {
	timeout, err := limitsTimeout(req.Limits, draftTimeout)
	if err != nil {
		return nil, console.Validation{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if len(req.Source) > maxRuleSource {
		return nil, console.Validation{}, console.Fail(console.ErrInvalid, "rule source too large")
	}
	p, _ := console.PrincipalFromContext(ctx)
	if err := s.examplesGuard(p, req.Source); err != nil {
		return nil, console.Validation{}, err
	}
	out := console.Validation{Meta: s.meta(), Problems: []console.Problem{}, Captures: []string{}}
	d, err := s.h.control.Draft([]byte(req.Source), rules.RuleID(req.Replaces))
	out.Problems = problemsOf(err)
	// Invalid drafts still carry the snapshot used for their diagnostics.
	if d == nil || d.Current == nil {
		return nil, console.Validation{}, console.Fail(console.ErrUnavailable, "rule control returned no draft snapshot")
	}
	policy, err := s.h.draftCurrentPolicy(ctx, d, has(p, console.ScopeReveal))
	if err != nil {
		return nil, console.Validation{}, mapped(err)
	}
	res, err := s.h.eval.Evaluate(ctx, policy, engine.EvaluationRequest{Kind: engine.EvaluateEditor, Editor: &engine.EditorRequest{RuleYAML: []byte(req.Source)}})
	if err != nil {
		// A refused, failed or timed-out editor evaluation is an error, never
		// a valid rule: without the engine's checks validity is unknown.
		return nil, console.Validation{}, mapped(err)
	}
	ed := res.Editor
	out.ExpandedPattern, out.Captures = ed.ExpandedPattern, nonNil(slices.Clone(ed.CaptureNames))
	for _, d := range ed.Diagnostics {
		out.Problems = append(out.Problems, console.Problem{Code: cmpOr(d.Code, console.CodeInvalid), Message: d.Message, Field: d.Field, Rule: d.Rule, File: d.File, Detail: d.Detail})
	}
	out.Valid = ed.Valid && len(out.Problems) == 0
	return d, out, nil
}

// evaluationInput turns the request's input into an engine case: a whole
// document walked by the engine, or explicit field text. Text with endpoint,
// path or key keeps that context literally; bare text is the legacy
// selector-only sample. Both inputs together are invalid.
func evaluationInput(doc *console.EvaluationDocument, text, endpoint, path, key string, field *rules.FieldSelector, maxBytes int) (engine.EvaluationCase, error) {
	if doc != nil {
		if len(doc.Body) > maxBytes {
			return engine.EvaluationCase{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "document.body", Message: "document exceeds limits.max_bytes"}
		}
		if text != "" || path != "" || key != "" {
			return engine.EvaluationCase{}, console.Fail(console.ErrInvalid, "document and text are exclusive")
		}
		if endpoint == "" || doc.Format == "" || doc.Operation == "" {
			return engine.EvaluationCase{}, console.Fail(console.ErrInvalid, "document needs endpoint, format and operation")
		}
		return engine.EvaluationCase{Document: engine.Document{Format: engine.Format(doc.Format), Operation: engine.Operation(doc.Operation), Body: []byte(doc.Body)}, EndpointID: endpoint}, nil
	}
	if len(text) > maxBytes || !utf8.ValidString(text) {
		return engine.EvaluationCase{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "sample", Message: "sample must be UTF-8 within limits.max_bytes (at most 64 KiB)"}
	}
	if endpoint != "" || path != "" || key != "" {
		return engine.EvaluationCase{Sample: &engine.FieldSample{Text: text, EndpointID: endpoint, Path: path, Key: key, Mode: engine.ContextualSample}}, nil
	}
	return engine.EvaluationCase{Sample: &engine.FieldSample{Text: text, Mode: engine.SelectorOnlySample, Selector: selector(field)}}, nil
}

// evalLimits are the request's evaluation limits lowered to the server's
// ceilings: zero means the ceiling, a request may only lower it.
type evalLimits struct {
	timeout              time.Duration
	maxBytes, maxResults int
	maxFlows             int
}

func limitsOf(l console.EvaluationLimits, ceiling time.Duration) (evalLimits, error) {
	if l.TimeoutMS < 0 || l.MaxBytes < 0 || l.MaxFindings < 0 || l.MaxFlows < 0 {
		return evalLimits{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "limits", Message: "limits must not be negative"}
	}
	lower := func(v, ceiling int64) int64 {
		if v == 0 || v > ceiling {
			return ceiling
		}
		return v
	}
	return evalLimits{
		timeout:    time.Duration(lower(l.TimeoutMS, ceiling.Milliseconds())) * time.Millisecond,
		maxBytes:   int(lower(l.MaxBytes, maxSample)),
		maxResults: int(lower(int64(l.MaxFindings), journal.HitLimit)),
		maxFlows:   int(lower(int64(l.MaxFlows), maxBacktest)),
	}, nil
}

// capture lets an evaluation return field text and finding values, bounded
// by the limits: the caller asks for analysis of its own input or of retained
// originals it may reveal.
func (l evalLimits) capture() engine.CapturePolicy {
	return engine.CapturePolicy{Mode: engine.CaptureOriginals, MaxBodyBytes: uint64(max(l.maxBytes, journal.BodyLimit)), MaxFindings: uint64(l.maxResults), IncludeFindingValues: true}
}

func limitsTimeout(l console.EvaluationLimits, ceiling time.Duration) (time.Duration, error) {
	lim, err := limitsOf(l, ceiling)
	return lim.timeout, err
}

// truncate keeps at most n findings and reports whether it dropped any.
func truncate(e console.Evaluation, n int) console.Evaluation {
	if len(e.Findings) > n {
		e.Findings, e.Complete, e.Reason = e.Findings[:n], false, "max_findings"
	}
	return e
}

func sampleFindingsOf(fields []engine.FieldEvaluation) []console.SampleFinding {
	out := []console.SampleFinding{}
	for _, f := range findingsOf(fields) {
		sp := sampleSpan(f)
		out = append(out, console.SampleFinding{Rule: f.RuleID, Type: f.EntityType, Span: console.Span{Start: sp.Start, End: sp.End}, CoveredBy: f.CoveredBy, Observed: f.Observed})
	}
	return out
}

func evaluationOf(fields []engine.FieldEvaluation) console.Evaluation {
	e := console.Evaluation{Complete: true, Findings: sampleFindingsOf(fields)}
	for _, f := range fields {
		if !f.Coverage.Complete {
			e.Complete, e.Reason = false, f.Coverage.Reason
		}
	}
	return e
}

// Draft evaluates a rule draft on one input three ways: the draft alone, the
// catalog in service and the catalog with the draft. Nothing is published.
func (s *Services) Draft(ctx context.Context, req console.DraftRequest) (console.DraftResult, error) {
	if _, err := s.authorize(ctx, req.Meta, console.OpRulesDraft); err != nil {
		return console.DraftResult{}, err
	}
	if err := s.requireControl(); err != nil {
		return console.DraftResult{}, err
	}
	lim, err := limitsOf(req.Limits, draftTimeout)
	if err != nil {
		return console.DraftResult{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, lim.timeout)
	defer cancel()
	d, v, err := s.validate(ctx, req)
	if err != nil {
		return console.DraftResult{}, err
	}
	out := console.DraftResult{Meta: s.meta(), Revision: d.Current.Revision, Validation: v, Shadowed: []console.SampleFinding{}, Lost: []console.SampleFinding{}}
	if d.Candidate == nil {
		return out, nil
	}
	canonical, err := yaml.Marshal(d.Rule)
	if err != nil {
		return console.DraftResult{}, mapped(err)
	}
	out.YAML, out.Model = string(canonical), modelJSON(string(canonical))
	if req.Document == nil && req.Sample == "" {
		return out, nil
	}
	in, err := evaluationInput(req.Document, req.Sample, req.Endpoint, req.Path, req.Key, d.Rule.Field, lim.maxBytes)
	if err != nil {
		return console.DraftResult{}, err
	}
	p, _ := console.PrincipalFromContext(ctx)
	current, candidate, solo, err := s.h.draftPolicies(ctx, d, has(p, console.ScopeReveal))
	if err != nil {
		return console.DraftResult{}, mapped(err)
	}
	in.ID = "draft"
	run := func(draft *engine.Policy) (engine.BacktestResult, error) {
		res, err := s.h.eval.Evaluate(ctx, current, engine.EvaluationRequest{Kind: engine.EvaluateDraft, Capture: lim.capture(),
			Draft: &engine.DraftRequest{Draft: draft, Cases: []engine.EvaluationCase{in}}})
		if err != nil {
			return engine.BacktestResult{}, mapped(err)
		}
		if len(res.Draft) != 1 {
			return engine.BacktestResult{}, console.Fail(console.ErrUnavailable, "evaluation returned no result")
		}
		return res.Draft[0], nil
	}
	with, err := run(candidate)
	if err != nil {
		return console.DraftResult{}, err
	}
	alone, err := run(solo)
	if err != nil {
		return console.DraftResult{}, err
	}
	out.Current, out.Candidate, out.Alone = truncate(evaluationOf(with.Current), lim.maxResults), truncate(evaluationOf(with.Draft), lim.maxResults), truncate(evaluationOf(alone.Draft), lim.maxResults)
	drafted := split(findingsOf(with.Draft)).masked
	for _, f := range split(findingsOf(alone.Draft)).masked {
		if g := findingAt(drafted, sampleSpan(f)); g == nil || g.RuleID != string(d.Rule.ID) {
			sf := console.SampleFinding{Rule: f.RuleID, Type: f.EntityType, Span: console.Span(sampleSpan(f))}
			if g != nil {
				sf.CoveredBy = g.RuleID
			}
			out.Shadowed = append(out.Shadowed, sf)
		}
	}
	for _, f := range split(findingsOf(with.Current)).masked {
		if !sameFinding(drafted, f) {
			sf := console.SampleFinding{Rule: f.RuleID, Type: f.EntityType, Span: console.Span(sampleSpan(f))}
			if g := findingAt(drafted, sampleSpan(f)); g != nil {
				sf.CoveredBy = g.RuleID
			}
			out.Lost = append(out.Lost, sf)
		}
	}
	return out, nil
}

// Examples checks positive and negative examples of a draft rule in isolation.
func (s *Services) Examples(ctx context.Context, req console.ExamplesRequest) (console.ExamplesResult, error) {
	if _, err := s.authorize(ctx, req.Meta, console.OpRulesExamples, console.ScopeReveal); err != nil {
		return console.ExamplesResult{}, err
	}
	if err := s.requireControl(); err != nil {
		return console.ExamplesResult{}, err
	}
	if len(req.Examples) == 0 || len(req.Examples) > maxExampleCount {
		return console.ExamplesResult{}, console.Fail(console.ErrInvalid, "between 1 and 50 examples are required")
	}
	lim, err := limitsOf(req.Limits, draftTimeout)
	if err != nil {
		return console.ExamplesResult{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, lim.timeout)
	defer cancel()
	d, err := s.h.control.Draft([]byte(req.Source), rules.RuleID(req.Replaces))
	if err != nil {
		return console.ExamplesResult{}, mapped(err)
	}
	cases := make([]engine.ExampleCase, 0, len(req.Examples))
	for i, e := range req.Examples {
		if len(e.Text) > maxExampleBytes {
			return console.ExamplesResult{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "examples[" + strconv.Itoa(i) + "]", Message: "example longer than 4096 bytes"}
		}
		in, err := evaluationInput(e.Document, e.Text, e.Endpoint, e.Path, e.Key, d.Rule.Field, min(lim.maxBytes, maxExampleBytes))
		if err != nil {
			return console.ExamplesResult{}, err
		}
		cases = append(cases, engine.ExampleCase{Name: strconv.Itoa(i), Document: in.Document, EndpointID: in.EndpointID, Sample: in.Sample, WantMatch: e.Expected})
	}
	solo, err := s.h.eval.Compile(ctx, d.Alone)
	if err != nil {
		return console.ExamplesResult{}, mapped(err)
	}
	res, err := s.h.eval.Evaluate(ctx, solo, engine.EvaluationRequest{Kind: engine.EvaluateExamples, Capture: lim.capture(),
		Examples: &engine.ExamplesRequest{RuleID: string(d.Rule.ID), Cases: cases}})
	if err != nil {
		return console.ExamplesResult{}, mapped(err)
	}
	out := console.ExamplesResult{Meta: s.meta(), Results: []console.ExampleResult{}, Complete: len(res.Examples) == len(cases)}
	for i, r := range res.Examples {
		out.Results = append(out.Results, console.ExampleResult{Index: i, Passed: r.Passed, Evaluation: truncate(console.Evaluation{Complete: true, Findings: sampleFindingsOf([]engine.FieldEvaluation{{Findings: r.Findings}})}, lim.maxResults)})
	}
	return out, nil
}

// Backtest replays saved original requests under the catalog in service and
// under the draft. It runs only on complete retained originals.
func (s *Services) Backtest(ctx context.Context, req console.BacktestRequest) (console.BacktestResult, error) {
	if _, err := s.authorize(ctx, req.Meta, console.OpRulesBacktest); err != nil {
		return console.BacktestResult{}, err
	}
	if err := s.requireControl(); err != nil {
		return console.BacktestResult{}, err
	}
	if req.Query.Status != "" || req.Query.Endpoint != "" || req.Query.WithFindings || req.Query.Cursor != "" {
		return console.BacktestResult{}, console.Fail(console.ErrInvalid, "backtest replays the latest flows; filters are not supported yet")
	}
	lim, err := limitsOf(req.Limits, backtestTimeout)
	if err != nil {
		return console.BacktestResult{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, lim.timeout)
	defer cancel()
	d, err := s.h.control.Draft([]byte(req.Source), rules.RuleID(req.Replaces))
	if err != nil {
		return console.BacktestResult{}, mapped(err)
	}
	current, candidate, _, err := s.h.draftPolicies(ctx, d, true)
	if err != nil {
		return console.BacktestResult{}, mapped(err)
	}
	limit := min(cmpInt(req.Query.Limit, lim.maxFlows), lim.maxFlows)
	examples := min(maxExamples, lim.maxResults)
	id := string(d.Rule.ID)
	before, after, observed := map[string]int64{}, map[string]int64{}, map[string]int64{}
	out := console.BacktestResult{Meta: s.meta(), Revision: d.Current.Revision, SkipReasons: map[string]int{}, Deltas: []console.RuleDelta{}, Added: []console.Example{}, Gone: []console.Example{}}
	counts, err := s.h.replay(journal.WithOriginals(ctx), limit, current, candidate, req.IncludeObserve || d.Rule.Action == rules.Observe,
		func(flow, path, text string, old, now replayFindings) {
			for _, f := range old.masked {
				before[f.RuleID]++
				if len(out.Gone) < examples && !sameFinding(now.masked, f) {
					out.Gone = append(out.Gone, exampleOf(flow, path, text, f))
				}
			}
			for _, f := range now.observed {
				observed[f.RuleID]++
			}
			for _, f := range now.masked {
				after[f.RuleID]++
				if len(out.Added) < examples && !sameFinding(old.masked, f) {
					out.Added = append(out.Added, exampleOf(flow, path, text, f))
				}
			}
		})
	if err != nil {
		return console.BacktestResult{}, mapped(err)
	}
	out.Available, out.Flows, out.Fields, out.Skipped, out.Partial = counts.Available, counts.Flows, counts.Fields, counts.Skipped, counts.Partial
	for reason, n := range counts.SkipReasons {
		out.SkipReasons[reason] = n
	}
	if s.h.hideReplay {
		out.Reason = "originals_not_stored"
	}
	rules := slices.Sorted(func(yield func(string) bool) {
		for r := range before {
			if !yield(r) {
				return
			}
		}
		for r := range after {
			if _, dup := before[r]; !dup && !yield(r) {
				return
			}
		}
	})
	for _, r := range rules {
		if r == id || before[r] != after[r] {
			out.Deltas = append(out.Deltas, console.RuleDelta{Rule: r, Before: before[r], After: after[r], Observed: observed[r]})
		}
	}
	if _, ok := before[id]; !ok {
		if _, ok := after[id]; !ok {
			out.Deltas = append([]console.RuleDelta{{Rule: id, Observed: observed[id]}}, out.Deltas...)
		}
	}
	return out, nil
}

func cmpInt(values ...int) int {
	for _, v := range values {
		if v > 0 {
			return v
		}
	}
	return 0
}

func exampleOf(flow, path, text string, f engine.Finding) console.Example {
	e := snippet(text, sampleSpan(f), flow, path, f.RuleID)
	return console.Example{Flow: flow, Path: path, Text: e.Before + e.Text + e.After, Expected: true}
}

func validTTL(ttl int64) bool {
	return ttl == 0 || (ttl >= console.MinActionTTLSeconds && ttl <= console.MaxActionTTLSeconds)
}

func (s *Services) SetActions(ctx context.Context, req console.ActionsRequest) (console.ChangeResult, error) {
	audit, id, err := s.mutation(ctx, req.Mutation, console.OpRulesActions)
	if err != nil {
		return console.ChangeResult{}, err
	}
	if len(req.Rules) == 0 || len(req.Rules) > 5000 {
		return console.ChangeResult{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "rules", Message: "between 1 and 5000 rules are required"}
	}
	ids := make([]rules.RuleID, 0, len(req.Rules))
	seen := map[string]bool{}
	for _, r := range req.Rules {
		if r == "" || seen[r] {
			return console.ChangeResult{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "rules", Message: "rule IDs must be unique and nonempty"}
		}
		seen[r] = true
		ids = append(ids, rules.RuleID(r))
	}
	action := rules.RuleAction(req.Action)
	if action.Validate() != nil || !validTTL(req.TTLSeconds) || (req.TTLSeconds != 0 && action == rules.Enforce) {
		return console.ChangeResult{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "ttl_seconds", Message: "invalid action or TTL"}
	}
	if err := s.h.control.SetActionsFor(ids, action, time.Duration(req.TTLSeconds)*time.Second, audit); err != nil {
		return console.ChangeResult{}, mapped(err)
	}
	return s.changed(id), nil
}

// examplesGuard treats rule examples as reveal data for every editor operation.
func (s *Services) examplesGuard(p console.Principal, source string) error {
	if !has(p, console.ScopeReveal) && hasExamples(source) {
		return &console.ServiceError{Kind: console.ErrForbidden, Field: "examples", Message: "rule examples require the reveal scope"}
	}
	return nil
}

// readViewGuard protects existing examples even if the submitted view hid them.
func (s *Services) readViewGuard(ctx context.Context, rule string) error {
	p, _ := console.PrincipalFromContext(ctx)
	if has(p, console.ScopeReveal) {
		return nil
	}
	if src, err := s.h.control.Source(rules.RuleID(rule)); err == nil {
		return s.examplesGuard(p, src.YAML)
	}
	return nil
}

func (s *Services) Save(ctx context.Context, req console.SaveRuleRequest) (console.ChangeResult, error) {
	audit, id, err := s.mutation(ctx, req.Mutation, console.OpRulesSave)
	if err != nil {
		return console.ChangeResult{}, err
	}
	if len(req.Source) > maxRuleSource {
		return console.ChangeResult{}, console.Fail(console.ErrInvalid, "rule source too large")
	}
	p, _ := console.PrincipalFromContext(ctx)
	if err := s.examplesGuard(p, req.Source); err != nil {
		return console.ChangeResult{}, err
	}
	rule, err := rules.DecodeRule([]byte(req.Source))
	if err != nil {
		return console.ChangeResult{}, mapped(err)
	}
	if string(rule.ID) != req.Rule {
		return console.ChangeResult{}, mapped(rulesmgr.ErrRename)
	}
	replaces := rules.RuleID(req.Rule)
	if !req.Create {
		if err := s.readViewGuard(ctx, req.Rule); err != nil {
			return console.ChangeResult{}, err
		}
	}
	switch {
	case req.Create && req.ExpectedVersion != "":
		return console.ChangeResult{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "expected_version", Message: "a new rule has no version"}
	case req.Create:
		replaces = ""
	case req.ExpectedVersion == "":
		return console.ChangeResult{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "expected_version", Message: "expected_version is required"}
	}
	if _, err := s.h.control.SaveRuleAtVersion([]byte(req.Source), replaces, req.ExpectedVersion, audit); err != nil {
		return console.ChangeResult{}, mapped(err)
	}
	return s.changed(id), nil
}

func (s *Services) Delete(ctx context.Context, req console.DeleteRuleRequest) (console.ChangeResult, error) {
	audit, id, err := s.mutation(ctx, req.Mutation, console.OpRulesDelete)
	if err != nil {
		return console.ChangeResult{}, err
	}
	if err := s.readViewGuard(ctx, req.Rule); err != nil {
		return console.ChangeResult{}, err
	}
	if req.ExpectedVersion == "" {
		return console.ChangeResult{}, mapped(rulesmgr.ErrRuleChanged)
	}
	if err := s.h.control.DeleteRuleAtVersion(rules.RuleID(req.Rule), req.ExpectedVersion, audit); err != nil {
		return console.ChangeResult{}, mapped(err)
	}
	return s.changed(id), nil
}

func (s *Services) Reload(ctx context.Context, req console.Mutation) (console.ChangeResult, error) {
	audit, id, err := s.mutation(ctx, req, console.OpRulesReload)
	if err != nil {
		return console.ChangeResult{}, err
	}
	if err := s.h.control.ReloadAudited(audit); err != nil {
		return console.ChangeResult{}, mapped(err)
	}
	return s.changed(id), nil
}

func exceptionYAML(e rules.Exception, revealed bool) string {
	if !revealed {
		e.Value, e.Pattern = "", ""
	}
	// JSON is a YAML subset and gives the shared browser editor a lossless
	// structured representation without maintaining another YAML parser.
	b, err := json.Marshal(e)
	if err != nil {
		return ""
	}
	return string(b)
}

// Exceptions lists the effective exceptions. Their values and patterns can be
// the secrets they exempt, so they are shown only with the reveal scope.
func (s *Services) Exceptions(ctx context.Context, req console.ListRequest) (console.Page[console.Exception], error) {
	p, err := s.authorize(ctx, req.Meta, console.OpRulesExceptions)
	if err != nil {
		return console.Page[console.Exception]{}, err
	}
	if s.h.exceptions == nil {
		return console.Page[console.Exception]{}, console.Fail(console.ErrNotFound, "exceptions are not available")
	}
	limit, err := pageLimit(req.PageQuery, maxPage)
	if err != nil {
		return console.Page[console.Exception]{}, err
	}
	all := s.h.exceptions()
	scope := "exceptions\x00" + s.revision()
	start := 0
	if inner, err := s.uncursor(scope, req.Cursor); err != nil {
		return console.Page[console.Exception]{}, err
	} else if inner != "" {
		if start, err = strconv.Atoi(inner); err != nil || start < 0 || start > len(all) {
			return console.Page[console.Exception]{}, console.Fail(console.ErrInvalid, "invalid cursor")
		}
	}
	end := min(len(all), start+limit)
	out := console.Page[console.Exception]{Meta: s.meta(), Items: []console.Exception{}}
	for i, e := range all[start:end] {
		source := "project"
		if e.Console {
			source = "console"
		}
		version := ""
		if has(p, console.ScopeReveal) {
			version = shortHash(exceptionYAML(e.Exception, true))
		}
		out.Items = append(out.Items, console.Exception{ID: strconv.Itoa(start + i), YAML: exceptionYAML(e.Exception, has(p, console.ScopeReveal)), Source: source, Version: version})
	}
	if end < len(all) {
		out.Next = s.cursor(scope, strconv.Itoa(end))
	}
	return out, nil
}

func (s *Services) exceptionChange(ctx context.Context, req console.ExceptionRequest, op console.Operation, apply func(rules.Exception, rulesmgr.Audit) error) (console.ChangeResult, error) {
	audit, id, err := s.mutation(ctx, req.Mutation, op, console.ScopeReveal)
	if err != nil {
		return console.ChangeResult{}, err
	}
	if len(req.Exception.YAML) > maxAuditBody {
		return console.ChangeResult{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "exception.yaml", Message: "exception too large"}
	}
	e, err := rules.DecodeException([]byte(req.Exception.YAML))
	if err != nil {
		return console.ChangeResult{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "exception.yaml", Message: "invalid exception"}
	}
	if err := apply(e, audit); err != nil {
		return console.ChangeResult{}, mapped(err)
	}
	return s.changed(id), nil
}

// AddException and RemoveException name the exempted value, so they need reveal.
func (s *Services) AddException(ctx context.Context, req console.ExceptionRequest) (console.ChangeResult, error) {
	return s.exceptionChange(ctx, req, console.OpRulesExceptionAdd, s.controlAddException)
}

func (s *Services) RemoveException(ctx context.Context, req console.ExceptionRequest) (console.ChangeResult, error) {
	return s.exceptionChange(ctx, req, console.OpRulesExceptionRemove, s.controlRemoveException)
}

func (s *Services) controlAddException(e rules.Exception, a rulesmgr.Audit) error {
	return s.h.control.AddException(e, a)
}

func (s *Services) controlRemoveException(e rules.Exception, a rulesmgr.Audit) error {
	return s.h.control.RemoveException(e, a)
}

func (s *Services) PackPreview(ctx context.Context, req console.PackPreviewRequest) (console.PackPreview, error) {
	principal, err := s.authorize(ctx, req.Meta, console.OpRulesPackPreview)
	if err != nil {
		return console.PackPreview{}, err
	}
	if s.h.previewPack == nil {
		return console.PackPreview{}, console.Fail(console.ErrNotFound, "rule packs are not configured")
	}
	if req.Source == "" {
		return console.PackPreview{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "source", Message: "source is required"}
	}
	if req.Flows < 0 || req.Flows > maxBacktest {
		return console.PackPreview{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "flows", Message: "flows must be between 0 and 500"}
	}
	ctx, cancel := context.WithTimeout(ctx, backtestTimeout)
	defer cancel()
	h := s.h
	if has(principal, console.ScopeReveal) {
		ctx = journal.WithOriginals(ctx)
	} else {
		ctx = journal.WithoutOriginals(ctx)
		h.hideReplay = true
	}
	p, revision, err := h.packPreviewResult(ctx, req.Source, req.Rollback, req.Flows)
	if err != nil {
		return console.PackPreview{}, mapped(err)
	}
	hits := map[string]int64{}
	if rows, err := s.h.reader.Rules(ctx); err == nil {
		for _, r := range rows {
			hits[r.ID] = int64(r.Count)
		}
	}
	out := console.PackPreview{Meta: s.meta(), Source: req.Source, Revision: revision, Digest: p.Digest, Rollback: req.Rollback,
		Changes: []console.RuleChange{}, ExceptionsChanged: p.ExceptionsChanged, Problems: []console.Problem{},
		Replay: console.PackReplay{Available: p.Replay.Available, Flows: p.Replay.Flows, Fields: p.Replay.Fields, Skipped: p.Replay.Skipped,
			SkipReasons: map[string]int{}, Partial: p.Replay.Partial, Rules: []console.PackRuleDelta{}}}
	for k, v := range p.Replay.SkipReasons {
		out.Replay.SkipReasons[k] = v
	}
	switch {
	case !s.h.eval.Available():
		out.Replay.Reason = "evaluation_unavailable"
	case s.h.hideReplay:
		out.Replay.Reason = "originals_not_stored"
	}
	for _, c := range p.Changes {
		out.Changes = append(out.Changes, console.RuleChange{Rule: string(c.Rule), Change: c.Change, Fields: nonNil(slices.Clone(c.Fields)),
			Before: string(c.BeforeAction), After: string(c.AfterAction), JournalHits: hits[string(c.Rule)]})
	}
	for _, d := range p.Replay.Rules {
		out.Replay.Rules = append(out.Replay.Rules, console.PackRuleDelta{Rule: string(d.Rule), Before: int64(d.Before), After: int64(d.After),
			ObservedBefore: int64(d.ObservedBefore), ObservedAfter: int64(d.ObservedAfter)})
	}
	return out, nil
}

func (s *Services) packChange(ctx context.Context, req console.PackChangeRequest, op console.Operation, rollback bool) (console.ChangeResult, error) {
	audit, id, err := s.mutation(ctx, req.Mutation, op)
	if err != nil {
		return console.ChangeResult{}, err
	}
	if req.Source == "" || req.Digest == "" {
		return console.ChangeResult{}, console.Fail(console.ErrInvalid, "source and the preview digest are required")
	}
	if err := s.h.control.ChangePack(req.Source, rollback, req.Digest, audit); err != nil {
		return console.ChangeResult{}, mapped(err)
	}
	return s.changed(id), nil
}

func (s *Services) PackApply(ctx context.Context, req console.PackChangeRequest) (console.ChangeResult, error) {
	return s.packChange(ctx, req, console.OpRulesPackApply, false)
}

func (s *Services) PackRollback(ctx context.Context, req console.PackChangeRequest) (console.ChangeResult, error) {
	return s.packChange(ctx, req, console.OpRulesPackRollback, true)
}

func ruleIDs(ids []string) []rules.RuleID {
	out := make([]rules.RuleID, 0, len(ids))
	for _, r := range ids {
		out = append(out, rules.RuleID(r))
	}
	return out
}

// PromotePreview shows the patch moving console changes into a project file.
// The patch may carry rule examples, so it needs the reveal scope.
func (s *Services) PromotePreview(ctx context.Context, req console.PromotePreviewRequest) (console.PromotionPreview, error) {
	if _, err := s.authorize(ctx, req.Meta, console.OpRulesPromotePreview, console.ScopeReveal); err != nil {
		return console.PromotionPreview{}, err
	}
	if err := s.requireControl(); err != nil {
		return console.PromotionPreview{}, err
	}
	p, err := s.h.control.PromotionPatch(req.Target, ruleIDs(req.Rules))
	if err != nil {
		return console.PromotionPreview{}, mapped(err)
	}
	return console.PromotionPreview{Meta: s.meta(), Revision: s.revision(), Patch: p.Patch, Digest: p.ETag, Target: req.Target}, nil
}

func (s *Services) PromoteCommit(ctx context.Context, req console.PromoteRequest) (console.ChangeResult, error) {
	audit, id, err := s.mutation(ctx, req.Mutation, console.OpRulesPromoteCommit)
	if err != nil {
		return console.ChangeResult{}, err
	}
	if !s.h.promote {
		return console.ChangeResult{}, console.Fail(console.ErrNotFound, "promotion is disabled")
	}
	if req.Digest == "" {
		return console.ChangeResult{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "digest", Message: "the preview digest is required"}
	}
	if err := s.h.control.Promote(req.Target, ruleIDs(req.Rules), audit, req.Digest); err != nil {
		return console.ChangeResult{}, mapped(err)
	}
	return s.changed(id), nil
}

func historyCursor(next int64) string {
	if next <= 0 {
		return ""
	}
	return strconv.FormatInt(next, 10)
}

// History lists recorded rule changes. Sources may carry examples: without
// reveal they are shown without them.
func (s *Services) History(ctx context.Context, req console.HistoryRequest) (console.HistoryPage, error) {
	p, err := s.authorize(ctx, req.Meta, console.OpRulesHistory)
	if err != nil {
		return console.HistoryPage{}, err
	}
	page, since, err := s.historyPage(ctx, req.Rule, req.PageQuery)
	if err != nil {
		return console.HistoryPage{}, err
	}
	out := console.HistoryPage{Page: console.Page[console.HistoryEntry]{Meta: s.meta(), Items: []console.HistoryEntry{}, Next: page.next}, Since: since}
	revealed := has(p, console.ScopeReveal)
	for _, e := range page.items {
		h := console.HistoryEntry{Sequence: e.Seq, Trigger: e.Trigger, Rule: e.Rule, Target: e.Target, Change: e.Change, Before: e.Before, After: e.After,
			BeforeVersion: e.BeforeVersion, AfterVersion: e.AfterVersion, BeforeExpires: e.BeforeExpires, AfterExpires: e.AfterExpires, Audit: auditOf(e)}
		if !revealed {
			h.BeforeVersion = visibleSourceVersion(e.BeforeVersion, e.Before, false)
			h.AfterVersion = visibleSourceVersion(e.AfterVersion, e.After, false)
			h.Before, h.After = withoutExamples(e.Before), withoutExamples(e.After)
		}
		out.Items = append(out.Items, h)
	}
	return out, nil
}

// Audit lists recorded catalog changes, filtered in the store by verified
// subject and operation. A subject filter matches the authenticated identity
// only, never a caller label.
func (s *Services) Audit(ctx context.Context, req console.AuditRequest) (console.Page[console.Audit], error) {
	p, err := s.authorize(ctx, req.Meta, console.OpRulesAudit)
	if err != nil {
		return console.Page[console.Audit]{}, err
	}
	filter := rulehistory.Filter{Operation: string(req.Operation)}
	if req.Subject != "" {
		// Subjects belong to the caller's access model unless it is spelled "model:subject".
		filter.Principal = req.Subject
		if _, _, ok := cutModel(req.Subject); !ok {
			filter.Principal = string(p.Model) + ":" + req.Subject
		}
	}
	page, _, err := s.historyFind(ctx, filter, req.PageQuery)
	if err != nil {
		return console.Page[console.Audit]{}, err
	}
	out := console.Page[console.Audit]{Meta: s.meta(), Items: []console.Audit{}, Next: page.next}
	for _, e := range page.items {
		out.Items = append(out.Items, auditOf(e))
	}
	return out, nil
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}
