package inspector

import (
	"context"
	yaml "gopkg.in/yaml.v3"

	"errors"
	"github.com/andreeyka/llm-guard/console/evaluation"
	"github.com/andreeyka/llm-guard/engine"

	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/console/endpoints"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine/rules"
)

// The editor endpoints exist only with rules.console: write, next to the switch.
const (
	// A rule may contain fifty 4 KiB examples. JSON can encode a control
	// character in the editor's source string as a six-byte escape.
	maxRuleSource  = (64 << 10) + 6*50*(4<<10)
	maxSample      = 64 << 10
	maxBacktest    = 500
	backtestBudget = 20 * time.Second
	maxExamples    = 25
)

type option struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Category    string `json:"category,omitempty"`
	// Group sorts checks: value checks, context guards and value recovery.
	Group string `json:"group,omitempty"`
}

type ruleSchema struct {
	Endpoints   []string            `json:"endpoints"`
	Categories  []option            `json:"categories"`
	Actions     []option            `json:"actions"`
	Types       []option            `json:"types"`
	Boundaries  []option            `json:"boundaries"`
	Specificity []option            `json:"specificity"`
	Flags       []option            `json:"flags"`
	Keywords    []option            `json:"keyword_boundaries"`
	Checks      []option            `json:"checks"`
	Structures  []option            `json:"structures"`
	Macros      []option            `json:"macros"`
	Formats     map[string][]string `json:"formats"`
	RulesFile   string              `json:"rules_file"`
}

func registryOptions(entries []engine.RegistryEntry, id func(engine.RegistryEntry) string) []option {
	out := make([]option, 0, len(entries))
	for _, e := range entries {
		out = append(out, option{ID: id(e), Description: e.Description, Group: e.Group})
	}
	return out
}

func byName(e engine.RegistryEntry) string { return e.Name }

// schema describes the rule language to the editor. The registries come from
// the engine's editor evaluation; endpoints and the console file from control.
func (h handlers) schema(ctx context.Context) (ruleSchema, error) {
	res, err := h.eval.Evaluate(ctx, nil, engine.EvaluationRequest{Kind: engine.EvaluateEditor, Editor: &engine.EditorRequest{IncludeRegistries: true}})
	if err != nil {
		return ruleSchema{}, err
	}
	ed := res.Editor
	s := ruleSchema{
		Categories: registryOptions(ed.Categories, byName), Actions: registryOptions(ed.Actions, byName),
		Boundaries: registryOptions(ed.Boundaries, byName), Specificity: registryOptions(ed.Specificities, byName),
		Flags: registryOptions(ed.Flags, byName), Keywords: registryOptions(ed.Keywords, byName),
		Checks: registryOptions(ed.Checks, byName), Structures: registryOptions(ed.Structures, byName),
		// The editor inserts a macro by its pattern, {{name}}.
		Macros:    registryOptions(ed.Macros, func(e engine.RegistryEntry) string { return e.Pattern }),
		Formats:   map[string][]string{},
		RulesFile: rulesmgr.RulesFile,
	}
	// An entity type's group is its category; the form filters types by it.
	for _, t := range ed.EntityTypes {
		s.Types = append(s.Types, option{ID: t.Name, Description: t.Description, Category: t.Group})
	}
	// Each layout grammar lists the roles of its fields as examples.
	for _, t := range ed.Templates {
		s.Formats[t.Name] = slices.Clone(t.Examples)
	}
	s.Endpoints = []string{endpoints.CompatibleID}
	for _, e := range h.control.Snapshot().Endpoints.Entries() {
		s.Endpoints = append(s.Endpoints, e.ID)
	}
	slices.Sort(s.Endpoints)
	s.Endpoints = slices.Compact(s.Endpoints)
	return s, nil
}

// draftRequest carries the rule as YAML or JSON text, as the editor has it.
type draftRequest struct {
	Source string `json:"source"`
	// Replaces names the rule being edited; empty for a new rule.
	Replaces string `json:"replaces"`
	Sample   string `json:"sample"`
	Flows    int    `json:"flows"`
}

// ruleProblem is the editor-facing form of a rejected draft.
type ruleProblem struct {
	Kind    string `json:"kind"`
	File    string `json:"file,omitempty"`
	Rule    string `json:"rule,omitempty"`
	Field   string `json:"field,omitempty"`
	Detail  string `json:"detail,omitempty"`
	Message string `json:"message"`
}

func problem(err error) (ruleProblem, int) {
	var ce *rules.ConfigError
	switch {
	case errors.Is(err, rulesmgr.ErrPackPreview):
		return ruleProblem{Kind: "preview_changed", Message: "Каталог или версия набора изменились. Откройте изменения ещё раз."}, http.StatusConflict
	case errors.Is(err, rulesmgr.ErrPromotionPreview):
		return ruleProblem{Kind: "preview_changed", Message: err.Error()}, http.StatusConflict
	case errors.Is(err, rulesmgr.ErrTargetChanged):
		return ruleProblem{Kind: "target_changed", File: rulesmgr.Describe(err).File, Field: "target", Message: err.Error()}, http.StatusConflict
	case errors.Is(err, rulesmgr.ErrPromotionConflict):
		return ruleProblem{Kind: "promotion_conflict", Message: err.Error()}, http.StatusConflict
	case errors.Is(err, rulesmgr.ErrPromotionTarget):
		return ruleProblem{Kind: "promotion_target", File: rulesmgr.Describe(err).File, Field: "target", Message: err.Error()}, http.StatusBadRequest
	case errors.Is(err, rulesmgr.ErrRemotePromotion):
		return ruleProblem{Kind: "remote_promotion", Message: err.Error()}, http.StatusForbidden
	case errors.Is(err, rulesmgr.ErrPromotionReadOnly):
		return ruleProblem{Kind: "promotion_read_only", File: rulesmgr.Describe(err).File, Message: err.Error()}, http.StatusForbidden
	case errors.As(err, &ce):
		p := rulesmgr.Describe(err)
		switch {
		case ce.Kind == rules.ConfigErrorExample && strings.HasPrefix(ce.Field, "examples.skip["):
			p.Message = "Правило всё ещё находит значение в " + ce.Field + ". Сначала добавьте исключение или исправьте правило."
		case ce.Kind == rules.ConfigErrorExample && strings.HasPrefix(ce.Field, "examples.match["):
			p.Message = "Правило ничего не находит в " + ce.Field + ". Проверьте текст примера и условия правила."
		case ce.Field == "examples" && ce.Kind == rules.ConfigErrorInvalidRule:
			p.Message = "В правиле может быть не больше 50 примеров match и skip суммарно. Удалите лишние примеры."
		case ce.Kind == rules.ConfigErrorInvalidRule && strings.HasPrefix(ce.Field, "examples."):
			p.Message = "Укажите в " + ce.Field + " непустой текст UTF-8 длиной до 4096 байт."
		}
		return ruleProblem{Kind: p.Kind, File: p.File, Rule: p.Rule, Field: p.Field, Detail: p.Detail, Message: p.Message}, http.StatusUnprocessableEntity
	case errors.Is(err, rulesmgr.ErrRuleChanged):
		return ruleProblem{Kind: "rule_changed", Message: "Версия правила изменилась. Обновите страницу и повторите сохранение."}, http.StatusConflict
	case errors.Is(err, rulesmgr.ErrRuleExists):
		return ruleProblem{Kind: "exists", Field: "id", Message: err.Error()}, http.StatusConflict
	case errors.Is(err, rulesmgr.ErrRename):
		return ruleProblem{Kind: "rename", Field: "id", Message: err.Error()}, http.StatusConflict
	case errors.Is(err, rulesmgr.ErrConsoleChanged):
		return ruleProblem{Kind: "console_changed", File: rulesmgr.RulesFile, Message: err.Error()}, http.StatusConflict
	case errors.Is(err, rulesmgr.ErrUnknownRule):
		return ruleProblem{Kind: "unknown", Message: err.Error()}, http.StatusNotFound
	case errors.Is(err, rulesmgr.ErrNotConsole):
		return ruleProblem{Kind: "not_console", Message: err.Error()}, http.StatusConflict
	default:
		// A failure of another layer, say a broken hand-written file, carries its name.
		p := rulesmgr.Describe(err)
		return ruleProblem{Kind: "catalog", File: p.File, Message: err.Error()}, http.StatusUnprocessableEntity
	}
}

// ruleModel turns rule YAML into the JSON object the form edits.
func ruleModel(source string) (any, error) {
	var m any
	if err := yaml.Unmarshal([]byte(source), &m); err != nil {
		return nil, err
	}
	if _, ok := m.(map[string]any); !ok {
		return nil, errors.New("not a mapping")
	}
	return m, nil
}

// captureNames lists the named groups of a rule so the form can offer them.
// The engine's editor evaluation reports them; without it the list is empty.
func (h handlers) captureNames(ctx context.Context, source string) []string {
	res, err := h.eval.Evaluate(ctx, nil, engine.EvaluationRequest{Kind: engine.EvaluateEditor, Editor: &engine.EditorRequest{RuleYAML: []byte(source)}})
	if err != nil || res.Editor == nil {
		return []string{}
	}
	return append([]string{}, res.Editor.CaptureNames...)
}

type segment struct {
	Text     string `json:"text"`
	Rule     string `json:"rule,omitempty"`
	Type     string `json:"type,omitempty"`
	Category string `json:"category,omitempty"`
}

type match struct {
	Text string `json:"text"`
	Rule string `json:"rule"`
	Type string `json:"type"`
	// By is the rule whose finding covers the span instead.
	By string `json:"by,omitempty"`
}

type draftResponse struct {
	Model    any          `json:"model"`
	YAML     string       `json:"yaml"`
	Captures []string     `json:"captures"`
	Error    *ruleProblem `json:"error,omitempty"`
	// Segments split the sample into plain text and findings of the drafted catalog.
	Segments []segment `json:"segments"`
	// Shadowed are matches of the draft alone that another rule takes over.
	Shadowed []match `json:"shadowed"`
	// Lost are findings of the catalog in service that the draft removes.
	Lost []match `json:"lost"`
	// Observed are matches of rules in observe mode: found, not masked. By
	// names the masked finding that already covers the value.
	Observed []match `json:"observed"`
}

func overlaps(a, b engine.Span) bool { return a.Start < b.End && b.Start < a.End }

// sampleSpan is the finding's position in the evaluated field text.
func sampleSpan(f engine.Finding) engine.Span {
	switch {
	case f.Decoded != nil:
		return *f.Decoded
	case f.Source != nil:
		return *f.Source
	}
	return engine.Span{}
}

func findingAt(fs []engine.Finding, span engine.Span) *engine.Finding {
	for i := range fs {
		if overlaps(sampleSpan(fs[i]), span) {
			return &fs[i]
		}
	}
	return nil
}

func sameFinding(fs []engine.Finding, f engine.Finding) bool {
	return slices.ContainsFunc(fs, func(g engine.Finding) bool { return sampleSpan(g) == sampleSpan(f) && g.RuleID == f.RuleID })
}

// evaluationProblem tells the editor why the engine could not evaluate.
func evaluationProblem(err error) ruleProblem {
	if evaluation.NotImplemented(err) {
		return ruleProblem{Kind: "evaluation_unavailable", Message: "Проверка недоступна: движок пока не выполняет оценку правил (Evaluate)."}
	}
	return ruleProblem{Kind: "scan", Message: "the sample could not be scanned within the work budget"}
}

// draftPolicies compiles the catalog in service, the catalog with the draft
// and the draft alone through the public engine API.
func (h handlers) draftPolicies(ctx context.Context, d *rulesmgr.Draft, exceptions bool) (current, candidate, alone *engine.Policy, err error) {
	if current, err = h.draftCurrentPolicy(ctx, d, exceptions); err != nil {
		return
	}
	spec := d.Candidate.Spec()
	spec.IgnoreExceptions = !exceptions
	if candidate, err = h.eval.Compile(ctx, spec); err != nil {
		return
	}
	spec = d.Alone
	spec.IgnoreExceptions = !exceptions
	alone, err = h.eval.Compile(ctx, spec)
	return
}

func (h handlers) draftCurrentPolicy(ctx context.Context, d *rulesmgr.Draft, exceptions bool) (*engine.Policy, error) {
	spec := d.Current.Spec()
	spec.IgnoreExceptions = !exceptions
	return h.eval.Policy(ctx, d.Current.Revision, spec)
}

func selector(f *rules.FieldSelector) *engine.SampleSelector {
	if f == nil {
		return nil
	}
	return &engine.SampleSelector{Keys: f.Keys, Structure: string(f.Structure)}
}

// sampleFindings evaluates the sample the legacy way: the rule's selector
// applies, contextual scope does not, as DetectSample did.
func (h handlers) sampleFindings(ctx context.Context, current, draft *engine.Policy, sample string, field *rules.FieldSelector) (engine.BacktestResult, error) {
	in := &engine.FieldSample{Text: sample, Mode: engine.SelectorOnlySample, Selector: selector(field)}
	res, err := h.eval.Evaluate(ctx, current, engine.EvaluationRequest{Kind: engine.EvaluateDraft, Capture: replayCapture,
		Draft: &engine.DraftRequest{Draft: draft, Cases: []engine.EvaluationCase{{ID: "sample", Sample: in}}}})
	if err != nil {
		return engine.BacktestResult{}, err
	}
	if len(res.Draft) != 1 {
		return engine.BacktestResult{}, &engine.Fault{Code: "refused", Stage: "evaluate"}
	}
	return res.Draft[0], nil
}

func findingsOf(fields []engine.FieldEvaluation) []engine.Finding {
	var out []engine.Finding
	for _, f := range fields {
		out = append(out, f.Findings...)
	}
	slices.SortStableFunc(out, func(a, b engine.Finding) int { return sampleSpan(a).Start - sampleSpan(b).Start })
	return out
}

type example struct {
	Flow   string `json:"flow"`
	Path   string `json:"path"`
	Rule   string `json:"rule"`
	Before string `json:"before"`
	Text   string `json:"text"`
	After  string `json:"after"`
}

type ruleDelta struct {
	Rule   string `json:"rule"`
	Before int    `json:"before"`
	After  int    `json:"after"`
	// Observed counts matches of a draft in observe mode, which mask nothing.
	Observed int `json:"observed,omitempty"`
}

type backtestResponse struct {
	replayCounts
	// Rule counts findings of the drafted rule before and after.
	Rule   ruleDelta   `json:"rule"`
	Others []ruleDelta `json:"others"`
	Added  []example   `json:"added"`
	Gone   []example   `json:"gone"`
}

func snippet(text string, span engine.Span, flow, path string, rule string) example {
	const around = 40
	start, end := span.Start, span.End
	if start < 0 || end > len(text) || start > end {
		return example{Flow: flow, Path: path, Rule: rule}
	}
	from, to := max(0, start-around), min(len(text), end+around)
	for from > 0 && !utf8.RuneStart(text[from]) {
		from--
	}
	for to < len(text) && !utf8.RuneStart(text[to]) {
		to++
	}
	return example{Flow: flow, Path: path, Rule: rule, Before: text[from:start], Text: text[start:end], After: text[end:to]}
}
