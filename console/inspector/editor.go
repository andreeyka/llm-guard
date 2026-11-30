package inspector

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/andreeyka/llm-guard/console/evaluation"
	"github.com/andreeyka/llm-guard/engine"
	"log/slog"
	"mime"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/andreeyka/llm-guard/console/endpoints"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine/catalog"
	"github.com/andreeyka/llm-guard/engine/detect"
	"github.com/andreeyka/llm-guard/engine/domain"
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

// allChecks lists every check the loader accepts, in declaration order.
var allChecks = []catalog.CheckID{
	catalog.ValidatorLuhn, catalog.ValidatorSNILS, catalog.ValidatorINNPerson, catalog.ValidatorINNOrg, catalog.ValidatorOGRN,
	catalog.ValidatorOGRNIP, catalog.ValidatorIBANMod97, catalog.ValidatorEmailASCII, catalog.ValidatorPaymentCard, catalog.ValidatorIPv4,
	catalog.ValidatorIPv6, catalog.ValidatorUserHostDNS, catalog.ValidatorUserHostIPv4, catalog.ValidatorUserHostIPv6,
	catalog.ValidatorEmailPersonal, catalog.ValidatorNameWithPatronymic, catalog.ValidatorFIOInitials, catalog.ValidatorDNI,
	catalog.ValidatorSSN, catalog.ValidatorSocialSecurity, catalog.ValidatorPhoneFormattedTenDigit, catalog.ValidatorPhoneE164,
	catalog.ValidatorMixedChars, catalog.ValidatorNotFQCN, catalog.ValidatorDomainName, catalog.ValidatorTimezone, catalog.ValidatorISOOffsetTimestamp, catalog.ValidatorCoordinates, catalog.ValidatorGridCoordinates,
	catalog.SecretExcludeAnthropic, catalog.SecretExcludeNumericURLPassword, catalog.SecretExcludeReference,
	catalog.SecretASCIILetterLead, catalog.SecretExcludeFunctionCall, catalog.SecretEntropyTokenBoundaries,
	catalog.SecretUnicodeWordLead, catalog.SecretUnicodeWordEnd, catalog.SecretUnicodeValueEnd, catalog.SecretCurlWordPrefix,
	catalog.SecretContextPhraseLead, catalog.SecretCLIArgumentLead, catalog.SecretAzureStorageAccountKey,
	catalog.SecretAzureStorageAccountSAS, catalog.ContextOutsideNumberRow, catalog.CheckAssignmentValue, catalog.CheckQuotedBase64Continuation,
}

func options[T ~string](values []T, describe func(T) string) []option {
	out := make([]option, 0, len(values))
	for _, v := range values {
		out = append(out, option{ID: string(v), Description: describe(v)})
	}
	return out
}

func checkOptions() []option {
	out := options(allChecks, catalog.CheckID.Description)
	for i := range out {
		switch {
		case i < slices.Index(allChecks, catalog.SecretExcludeAnthropic):
			out[i].Group = "value"
		case catalog.CheckID(out[i].ID) == catalog.CheckAssignmentValue || catalog.CheckID(out[i].ID) == catalog.CheckQuotedBase64Continuation:
			out[i].Group = "recover"
		default:
			out[i].Group = "context"
		}
	}
	return out
}

func macroOptions() []option {
	var out []option
	for _, m := range detect.Macros() {
		out = append(out, option{ID: "{{" + m.Name + "}}", Description: m.Description})
	}
	return out
}

// schema describes the rule language to the editor.
func (h handlers) schema() ruleSchema {
	s := ruleSchema{
		Categories: options([]domain.Category{domain.CategoryPII, domain.CategorySecrets}, domain.Category.Description),
		Actions:    options([]domain.RuleAction{domain.Enforce, domain.Observe, domain.Disabled}, domain.RuleAction.Description),
		Boundaries: options([]catalog.Boundary{catalog.BoundaryNone, catalog.BoundaryWord, catalog.BoundaryDigits, catalog.BoundaryAlnum,
			catalog.BoundaryPhone, catalog.BoundaryAddress, catalog.BoundaryIP, catalog.BoundaryIdentifier, catalog.BoundaryDNS, catalog.BoundaryCoordinate, catalog.BoundaryAuthority, catalog.BoundaryUserHost},
			catalog.Boundary.Description),
		Specificity: options([]catalog.Specificity{catalog.SpecificityDefault, catalog.SpecificityExplicitContext}, catalog.Specificity.Description),
		Flags:       options([]catalog.RegexFlag{catalog.RegexFlagIgnoreCase, catalog.RegexFlagMultiline}, catalog.RegexFlag.Description),
		Keywords: options([]catalog.KeywordBoundary{catalog.KeywordBoth, catalog.KeywordLeading, catalog.KeywordTrailing, catalog.KeywordNone},
			catalog.KeywordBoundary.Description),
		Checks:     checkOptions(),
		Structures: options(domain.Structures(), domain.Structure.Description),
		Macros:     macroOptions(),
		Formats:    catalog.LayoutFormatFields,
		RulesFile:  rulesmgr.RulesFile,
	}
	s.Endpoints = []string{endpoints.CompatibleID}
	for _, e := range h.control.Snapshot().Endpoints.Entries() {
		s.Endpoints = append(s.Endpoints, e.ID)
	}
	slices.Sort(s.Endpoints)
	s.Endpoints = slices.Compact(s.Endpoints)
	for _, t := range domain.EntityTypes() {
		s.Types = append(s.Types, option{ID: string(t), Description: t.Description(), Category: string(t.Category())})
	}
	return s
}

func (h handlers) ruleSchema(w http.ResponseWriter, r *http.Request) { send(w, h.schema(), nil) }

func (h handlers) ruleSource(w http.ResponseWriter, r *http.Request) {
	src, err := h.control.Source(domain.RuleID(r.PathValue("rule")))
	if errors.Is(err, rulesmgr.ErrUnknownRule) {
		http.Error(w, "unknown rule", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "rule source unavailable", http.StatusInternalServerError)
		return
	}
	model, _ := ruleModel(src.YAML)
	send(w, struct {
		rulesmgr.RuleSource
		Model any `json:"model"`
	}{src, model}, nil)
}

// draftRequest carries the rule as YAML or JSON text, as the editor has it.
type draftRequest struct {
	Source string `json:"source"`
	// Replaces names the rule being edited; empty for a new rule.
	Replaces string `json:"replaces"`
	Sample   string `json:"sample"`
	Flows    int    `json:"flows"`
}

// readChange accepts only same-site JSON, like the rule switch.
func readChange(w http.ResponseWriter, r *http.Request, limit int64, into any) bool {
	if !sameOrigin(r) {
		http.Error(w, "cross-site request", http.StatusForbidden)
		return false
	}
	if t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || t != "application/json" {
		http.Error(w, "expected application/json", http.StatusUnsupportedMediaType)
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return false
	}
	return true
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
	var ce *catalog.ConfigError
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
		case ce.Kind == catalog.ConfigErrorExample && strings.HasPrefix(ce.Field, "examples.skip["):
			p.Message = "Правило всё ещё находит значение в " + ce.Field + ". Сначала добавьте исключение или исправьте правило."
		case ce.Kind == catalog.ConfigErrorExample && strings.HasPrefix(ce.Field, "examples.match["):
			p.Message = "Правило ничего не находит в " + ce.Field + ". Проверьте текст примера и условия правила."
		case ce.Field == "examples" && ce.Kind == catalog.ConfigErrorInvalidRule:
			p.Message = "В правиле может быть не больше 50 примеров match и skip суммарно. Удалите лишние примеры."
		case ce.Kind == catalog.ConfigErrorInvalidRule && strings.HasPrefix(ce.Field, "examples."):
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

func sendProblem(w http.ResponseWriter, err error) {
	p, code := problem(err)
	writeProblem(w, code, p)
}

func writeProblem(w http.ResponseWriter, code int, p ruleProblem) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(struct {
		Error ruleProblem `json:"error"`
	}{p})
}

// sendEvaluationError reports an analysis the engine refused or cannot run yet.
func sendEvaluationError(w http.ResponseWriter, err error) {
	code := http.StatusUnprocessableEntity
	if evaluation.NotImplemented(err) {
		code = http.StatusNotImplemented
	}
	writeProblem(w, code, evaluationProblem(err))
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
func (h handlers) draftPolicies(ctx context.Context, d *rulesmgr.Draft) (current, candidate, alone *engine.Policy, err error) {
	if current, err = h.eval.Policy(ctx, d.Current.Revision, d.Current.Spec()); err != nil {
		return
	}
	if candidate, err = h.eval.Compile(ctx, d.Candidate.Spec()); err != nil {
		return
	}
	alone, err = h.eval.Compile(ctx, d.Alone)
	return
}

func selector(f *catalog.FieldSelector) *engine.SampleSelector {
	if f == nil {
		return nil
	}
	return &engine.SampleSelector{Keys: f.Keys, Structure: string(f.Structure)}
}

// sampleFindings evaluates the sample the legacy way: the rule's selector
// applies, contextual scope does not, as DetectSample did.
func (h handlers) sampleFindings(ctx context.Context, current, draft *engine.Policy, sample string, field *catalog.FieldSelector) (engine.BacktestResult, error) {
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

func (h handlers) ruleDraft(w http.ResponseWriter, r *http.Request) {
	var req draftRequest
	if !readChange(w, r, 6*(maxRuleSource+maxSample)+1024, &req) {
		return
	}
	if len(req.Sample) > maxSample || len(req.Source) > maxRuleSource || !utf8.ValidString(req.Sample) {
		http.Error(w, "draft too large", http.StatusRequestEntityTooLarge)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	out := draftResponse{Segments: []segment{}, Shadowed: []match{}, Lost: []match{}, Observed: []match{}}
	out.Model, _ = ruleModel(req.Source)
	d, err := h.control.Draft([]byte(req.Source), domain.RuleID(req.Replaces))
	if err != nil {
		p, _ := problem(err)
		out.Error = &p
		out.Captures = h.captureNames(ctx, req.Source)
		if req.Sample != "" {
			out.Segments = append(out.Segments, segment{Text: req.Sample})
		}
		send(w, out, nil)
		return
	}
	canonical, err := yaml.Marshal(d.Rule)
	if err != nil {
		send(w, nil, err)
		return
	}
	out.YAML = string(canonical)
	out.Model, _ = ruleModel(out.YAML)
	out.Captures = h.captureNames(ctx, out.YAML)
	if req.Sample == "" {
		send(w, out, nil)
		return
	}
	fail := func(err error) {
		p := evaluationProblem(err)
		out.Error = &p
		out.Segments = append(out.Segments[:0], segment{Text: req.Sample})
		send(w, out, nil)
	}
	current, candidate, solo, err := h.draftPolicies(ctx, d)
	if err != nil {
		fail(err)
		return
	}
	withDraft, err := h.sampleFindings(ctx, current, candidate, req.Sample, d.Rule.Field)
	if err != nil {
		fail(err)
		return
	}
	alone, err := h.sampleFindings(ctx, current, solo, req.Sample, d.Rule.Field)
	if err != nil {
		fail(err)
		return
	}
	drafted, observed := split(findingsOf(withDraft.Draft)).masked, split(findingsOf(withDraft.Draft)).observed
	at := 0
	text := func(f engine.Finding) string { s := sampleSpan(f); return req.Sample[s.Start:s.End] }
	for _, f := range drafted {
		s := sampleSpan(f)
		if s.Start > at {
			out.Segments = append(out.Segments, segment{Text: req.Sample[at:s.Start]})
		}
		out.Segments = append(out.Segments, segment{Text: text(f), Rule: f.RuleID, Type: f.EntityType, Category: string(domain.EntityType(f.EntityType).Category())})
		at = s.End
	}
	if at < len(req.Sample) {
		out.Segments = append(out.Segments, segment{Text: req.Sample[at:]})
	}
	if d.Rule.Action == domain.Enforce {
		for _, f := range split(findingsOf(alone.Draft)).masked {
			if g := findingAt(drafted, sampleSpan(f)); g == nil || g.RuleID != string(d.Rule.ID) {
				m := match{Text: text(f), Rule: f.RuleID, Type: f.EntityType}
				if g != nil {
					m.By = g.RuleID
				}
				out.Shadowed = append(out.Shadowed, m)
			}
		}
	}
	for _, f := range observed {
		m := match{Text: text(f), Rule: f.RuleID, Type: f.EntityType}
		if g := findingAt(drafted, sampleSpan(f)); g != nil {
			m.By = g.RuleID
		}
		out.Observed = append(out.Observed, m)
	}
	for _, f := range split(findingsOf(withDraft.Current)).masked {
		if !sameFinding(drafted, f) {
			m := match{Text: text(f), Rule: f.RuleID, Type: f.EntityType}
			if g := findingAt(drafted, sampleSpan(f)); g != nil {
				m.By = g.RuleID
			}
			out.Lost = append(out.Lost, m)
		}
	}
	send(w, out, nil)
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

// ruleBacktest replays the original requests of recent flows through the
// catalog in service and through the draft, and reports what changes. It needs
// journal.store_originals: the private view leaves nothing to replay.
func (h handlers) ruleBacktest(w http.ResponseWriter, r *http.Request) {
	var req draftRequest
	if !readChange(w, r, 6*maxRuleSource+1024, &req) {
		return
	}
	if len(req.Source) > maxRuleSource {
		http.Error(w, "rule source too large", http.StatusRequestEntityTooLarge)
		return
	}
	d, err := h.control.Draft([]byte(req.Source), domain.RuleID(req.Replaces))
	if err != nil {
		sendProblem(w, err)
		return
	}
	out := backtestResponse{Rule: ruleDelta{Rule: string(d.Rule.ID)}, Others: []ruleDelta{}, Added: []example{}, Gone: []example{}}
	current, candidate, _, err := h.draftPolicies(r.Context(), d)
	if err != nil {
		sendEvaluationError(w, err)
		return
	}
	before, after := map[string]int{}, map[string]int{}
	out.replayCounts, err = h.replay(r.Context(), req.Flows, current, candidate, d.Rule.Action == domain.Observe,
		func(flow, path, text string, old, now replayFindings) {
			for _, f := range old.masked {
				before[f.RuleID]++
				if len(out.Gone) < maxExamples && !sameFinding(now.masked, f) {
					out.Gone = append(out.Gone, snippet(text, sampleSpan(f), flow, path, f.RuleID))
				}
			}
			for _, f := range now.observed {
				if f.RuleID == string(d.Rule.ID) {
					out.Rule.Observed++
				}
			}
			for _, f := range now.masked {
				after[f.RuleID]++
				if len(out.Added) < maxExamples && !sameFinding(old.masked, f) {
					out.Added = append(out.Added, snippet(text, sampleSpan(f), flow, path, f.RuleID))
				}
			}
		})
	if err != nil {
		sendEvaluationError(w, err)
		return
	}
	id := string(d.Rule.ID)
	out.Rule.Before, out.Rule.After = before[id], after[id]
	for rule := range before {
		if _, ok := after[rule]; !ok {
			after[rule] = 0
		}
	}
	for rule, n := range after {
		if rule != id && n != before[rule] {
			out.Others = append(out.Others, ruleDelta{Rule: rule, Before: before[rule], After: n})
		}
	}
	slices.SortFunc(out.Others, func(a, b ruleDelta) int { return strings.Compare(a.Rule, b.Rule) })
	send(w, out, nil)
}

// saveRule creates or replaces a rule: PUT {"source": "...", "create": bool}.
func (h handlers) saveRule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		changeNote
		Source  string `json:"source"`
		Create  bool   `json:"create"`
		Version string `json:"version"`
	}
	if !readChange(w, r, 6*maxRuleSource+maxAuditBody, &req) {
		return
	}
	if len(req.Source) > maxRuleSource {
		http.Error(w, "rule source too large", http.StatusRequestEntityTooLarge)
		return
	}
	audit, ok := req.audit(w, r)
	if !ok {
		return
	}
	id := domain.RuleID(r.PathValue("rule"))
	replaces := id
	if req.Create {
		replaces = ""
	}
	rule, err := catalog.DecodeRule([]byte(req.Source))
	if err == nil && rule.ID != id {
		err = rulesmgr.ErrRename
	}
	if err == nil {
		_, err = h.control.SaveRuleAtVersion([]byte(req.Source), replaces, req.Version, audit)
	}
	if err != nil {
		p, _ := problem(err)
		slog.Warn("console rule save rejected", "rule", id, "kind", p.Kind, "field", p.Field)
		sendProblem(w, err)
		return
	}
	slog.Info("rule saved from console", "rule", id, "created", req.Create, "action", rule.Action, "remote", r.RemoteAddr)
	src, err := h.control.Source(id)
	send(w, src, err)
}

// deleteRule drops the console version: a built-in returns to its shipped
// state, a console-made rule leaves the catalog.
func (h handlers) deleteRule(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		http.Error(w, "cross-site request", http.StatusForbidden)
		return
	}
	id := domain.RuleID(r.PathValue("rule"))
	var note changeNote
	if r.ContentLength != 0 && !readChange(w, r, maxAuditBody, &note) {
		return
	}
	audit, ok := note.audit(w, r)
	if !ok {
		return
	}
	if err := h.control.DeleteRule(id, audit); err != nil {
		sendProblem(w, err)
		return
	}
	slog.Info("console rule version removed", "rule", id, "remote", r.RemoteAddr)
	send(w, struct {
		ID string `json:"id"`
	}{string(id)}, nil)
}
