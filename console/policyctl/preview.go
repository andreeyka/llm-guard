package policyctl

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/policystore"
	"github.com/andreeyka/llm-guard/engine"
)

// previewCapture returns finding text to the authorized editor.
var previewCapture = engine.CapturePolicy{Mode: engine.CaptureOriginals, MaxBodyBytes: 1 << 20, MaxFindings: 1000, IncludeFindingValues: true}

// maxSample bounds a playground sample.
const maxSample = 64 << 10

// evaluator is the engine that runs isolated analyses. Evaluate takes the
// policy per call, so its own policy is a placeholder.
type evaluator struct {
	once sync.Once
	e    *engine.Engine
	err  error
}

func (c *Controller) engine(ctx context.Context) (*engine.Engine, error) {
	c.eval.once.Do(func() {
		p, err := engine.Compile(ctx, engine.PolicySpec{Builtins: emptyBuiltins, Mode: engine.ObserveMode, Budget: c.settings.Load().Budget})
		if err != nil {
			c.eval.err = err
			return
		}
		c.eval.e, c.eval.err = engine.New(p, engine.Options{}, engine.Dependencies{})
	})
	return c.eval.e, c.eval.err
}

// Evaluate runs an isolated engine analysis against p (nil: the default
// policy of the current bundle). A refused evaluation is an error.
func (c *Controller) Evaluate(ctx context.Context, p *engine.Policy, req engine.EvaluationRequest) (engine.EvaluationResult, error) {
	e, err := c.engine(ctx)
	if err != nil {
		return engine.EvaluationResult{}, err
	}
	if p == nil {
		p = c.Current().DefaultPolicy
	}
	res := e.Evaluate(ctx, p, req)
	if res.Fault != nil {
		return res, res.Fault
	}
	if !res.Accepted || res.Kind != req.Kind {
		return res, &engine.Fault{Code: "refused", Stage: "evaluate"}
	}
	return res, nil
}

// Builder form fields of recipe errors: the first word of a recipe error
// names the field it is about.
var (
	ruleFields   = []string{"id", "group", "category", "action", "tier", "title", "description", "tags", "mask_mode"}
	recipeFields = []string{"kind", "entity_type", "boundary", "min_length", "min_entropy", "keywords", "negative_keywords", "context_dampeners",
		"allowlist", "banlist", "stopwords", "checks", "scope", "examples"}
)

// fieldOf locates a recipe error for the builder form: a rule field, a
// shared recipe field or a parameter of the recipe kind.
func fieldOf(err error, kind string) string {
	msg := err.Error()
	if _, detail, ok := strings.Cut(msg, "\": "); ok {
		msg = detail
	}
	word := msg
	if i := strings.IndexFunc(msg, func(r rune) bool { return !(r == '_' || r >= 'a' && r <= 'z') }); i >= 0 {
		word = msg[:i]
	}
	switch {
	case word == "":
		return "recipe"
	case slices.Contains(ruleFields, word):
		return word
	case word == "value" || word == "generated":
		return "recipe." + kind + ".pattern"
	case slices.Contains(recipeFields, word):
		return "recipe." + word
	case strings.HasPrefix(msg, word+" parameters are missing"), word == "exactly":
		return "recipe.kind"
	}
	return "recipe." + kind + "." + word
}

// singleLayer renders one custom rule alone.
func singleLayer(r policystore.CustomRule) (engine.Layer, error) {
	data, err := policystore.CustomLayerYAML(policystore.RuntimePolicy{CustomRules: []policystore.CustomRule{r}})
	if err != nil {
		return engine.Layer{}, err
	}
	return engine.Layer{Name: policystore.CustomLayerName, YAML: data}, nil
}

// compilePreview compiles rule layers in mask mode with finding values
// captured, for previews only.
func (c *Controller) compilePreview(ctx context.Context, layers []engine.Layer, mode engine.Mode) (*engine.Policy, error) {
	return engine.Compile(ctx, engine.PolicySpec{Builtins: emptyBuiltins, Layers: layers, Mode: mode,
		Budget: c.settings.Load().Budget, Capture: previewCapture})
}

func (c *Controller) compileSingle(ctx context.Context, r policystore.CustomRule) (*engine.Policy, error) {
	layer, err := singleLayer(r)
	if err != nil {
		return nil, err
	}
	return c.compilePreview(ctx, []engine.Layer{layer}, engine.MaskMode)
}

// CandidatePolicy compiles the current default policy with r added (or
// replacing the custom rule of its ID).
func (c *Controller) CandidatePolicy(ctx context.Context, r policystore.CustomRule) (*engine.Policy, error) {
	b := c.Current()
	p := b.Policy.Clone()
	if i := slices.IndexFunc(p.CustomRules, func(x policystore.CustomRule) bool { return x.ID == r.ID }); i >= 0 {
		p.CustomRules[i] = r
	} else {
		p.CustomRules = append(p.CustomRules, r)
	}
	res := newResolver(p, b.ruleSets, profileByID(p, p.ActiveProfileID), nil)
	layers, err := renderLayers(p, b.ruleSets, res)
	if err != nil {
		return nil, err
	}
	return c.compileSpec(ctx, p, layers, b.Mode)
}

// PreviewCustomRule compiles a custom rule, validates it alone and in the
// full catalog, runs its examples and evaluates sample against the rule
// alone and the whole catalog, reporting conflicts and mask previews.
// Invalid rules are a result (Valid=false), not an error.
func (c *Controller) PreviewCustomRule(ctx context.Context, r policystore.CustomRule, sample, endpoint, path, key string) (console.BuilderPreview, error) {
	out := console.BuilderPreview{Errors: []console.FieldError{}, CaptureNames: []string{}, ExampleResults: []console.ExampleCheck{},
		Playground: console.Playground{RuleFindings: []console.PlaygroundFinding{}, CatalogFindings: []console.PlaygroundFinding{}, Conflicts: []console.PlaygroundConflict{}}}
	if len(sample) > maxSample {
		return out, &console.ServiceError{Kind: console.ErrInvalid, Field: "sample", Message: fmt.Sprintf("sample exceeds %d bytes", maxSample)}
	}
	bad := func(field, msg string) console.BuilderPreview {
		out.Errors = append(out.Errors, console.FieldError{Field: field, Message: msg})
		return out
	}
	compiled, err := policystore.CompileRecipe(r)
	if err != nil {
		return bad(fieldOf(err, r.Recipe.Kind), err.Error()), nil
	}
	pattern, _ := compiled["pattern"].(string)
	out.GeneratedPattern = pattern
	var flags []string
	if fl, ok := compiled["flags"].([]string); ok {
		flags = fl
	}
	prefix := ""
	for _, f := range flags {
		switch f {
		case "IGNORECASE":
			prefix += "i"
		case "MULTILINE":
			prefix += "m"
		}
	}
	if prefix != "" {
		prefix = "(?" + prefix + ")"
	}
	if re, err := regexp.Compile(prefix + pattern); err == nil {
		for _, n := range re.SubexpNames() {
			if n != "" && !slices.Contains(out.CaptureNames, n) {
				out.CaptureNames = append(out.CaptureNames, n)
			}
		}
	}

	// The rule alone, enforced, without its examples (they are run one by
	// one below so each reports its own result).
	alone := r
	alone.Action = policystore.ActionEnforce
	examples := alone.Recipe.Examples
	alone.Recipe.Examples = nil
	single, err := c.compileSingle(ctx, alone)
	if err != nil {
		return bad(faultField(err, "recipe"), faultMessage(err)), nil
	}
	if examples != nil {
		cases := []engine.ExampleCase{}
		texts := []console.ExampleCheck{}
		for _, t := range examples.Match {
			cases = append(cases, engine.ExampleCase{Name: t, WantMatch: true, Sample: &engine.FieldSample{Text: t, Mode: engine.SelectorOnlySample}})
			texts = append(texts, console.ExampleCheck{Text: t, WantMatch: true})
		}
		for _, t := range examples.Skip {
			cases = append(cases, engine.ExampleCase{Name: t, Sample: &engine.FieldSample{Text: t, Mode: engine.SelectorOnlySample}})
			texts = append(texts, console.ExampleCheck{Text: t})
		}
		if len(cases) > 0 {
			res, err := c.Evaluate(ctx, single, engine.EvaluationRequest{Kind: engine.EvaluateExamples, Capture: previewCapture,
				Examples: &engine.ExamplesRequest{RuleID: r.ID, Cases: cases}})
			if err != nil {
				return out, mapError(err)
			}
			for i, er := range res.Examples {
				if i >= len(texts) {
					break
				}
				check := texts[i]
				check.Matched, check.Passed, check.GotRules = er.Matched, er.Passed, ruleIDs(er.Findings)
				out.ExampleResults = append(out.ExampleResults, check)
				if !er.Passed {
					want := "match"
					if !check.WantMatch {
						want = "not match"
					}
					out.Errors = append(out.Errors, console.FieldError{Field: "recipe.examples", Message: fmt.Sprintf("example %q must %s the rule", check.Text, want)})
				}
			}
		}
	}

	// The full catalog with the rule.
	catalog, err := c.CandidatePolicy(ctx, r)
	if err != nil {
		out.Errors = append(out.Errors, console.FieldError{Field: faultField(err, "recipe"), Message: faultMessage(err)})
	}
	out.Valid = len(out.Errors) == 0
	if sample == "" {
		return out, nil
	}
	fs := engine.FieldSample{Text: sample, Mode: engine.SelectorOnlySample}
	if endpoint != "" || path != "" || key != "" {
		fs = engine.FieldSample{Text: sample, EndpointID: endpoint, Path: path, Key: key, Mode: engine.ContextualSample}
	}
	ruleFindings, err := c.sampleFindings(ctx, single, fs)
	if err != nil {
		return out, mapError(err)
	}
	masked := c.roundTrip(ctx, single, sample)
	mode := cmpOr(r.MaskMode, policystore.MaskToken)
	for _, f := range ruleFindings {
		sp, ok := spanOf(f)
		if f.RuleID != r.ID || !ok {
			continue
		}
		span := [2]int{sp.Start, sp.End}
		out.Playground.RuleFindings = append(out.Playground.RuleFindings, console.PlaygroundFinding{RuleID: f.RuleID, Start: span[0], End: span[1],
			Text: slice(sample, span), EntityType: f.EntityType, Mask: masked.replacements[span], MaskMode: mode, Observed: f.Observed})
	}
	if catalog == nil {
		return out, nil
	}
	catalogFindings, err := c.sampleFindings(ctx, catalog, fs)
	if err != nil {
		return out, mapError(err)
	}
	for _, f := range catalogFindings {
		sp, ok := spanOf(f)
		if !ok {
			continue
		}
		span := [2]int{sp.Start, sp.End}
		out.Playground.CatalogFindings = append(out.Playground.CatalogFindings, console.PlaygroundFinding{RuleID: f.RuleID, Start: span[0], End: span[1],
			Text: slice(sample, span), EntityType: f.EntityType, Observed: f.Observed, CoveredBy: f.CoveredBy})
	}
	out.Playground.Conflicts = conflicts(r.ID, out.Playground.RuleFindings, out.Playground.CatalogFindings)
	return out, nil
}

func faultField(err error, def string) string {
	var f *engine.Fault
	if errors.As(err, &f) && len(f.Diagnostics) > 0 && f.Diagnostics[0].Field != "" {
		return "recipe." + f.Diagnostics[0].Field
	}
	return def
}

func faultMessage(err error) string {
	var f *engine.Fault
	if errors.As(err, &f) && len(f.Diagnostics) > 0 {
		d := f.Diagnostics[0]
		msg := d.Message
		if d.Detail != "" {
			msg += ": " + d.Detail
		}
		if d.Rule != "" {
			msg = d.Rule + ": " + msg
		}
		return msg
	}
	return err.Error()
}

func slice(s string, span [2]int) string {
	if span[0] < 0 || span[1] > len(s) || span[0] > span[1] {
		return ""
	}
	return s[span[0]:span[1]]
}

func ruleIDs(fs []engine.Finding) []string {
	out := []string{}
	for _, f := range fs {
		if !slices.Contains(out, f.RuleID) {
			out = append(out, f.RuleID)
		}
	}
	return out
}

// sampleFindings evaluates one sample, observe rules included.
func (c *Controller) sampleFindings(ctx context.Context, p *engine.Policy, fs engine.FieldSample) ([]engine.Finding, error) {
	res, err := c.Evaluate(ctx, p, engine.EvaluationRequest{Kind: engine.EvaluateExamples, Capture: previewCapture,
		Examples: &engine.ExamplesRequest{Cases: []engine.ExampleCase{{Name: "sample", WantMatch: true, Sample: &fs}}}})
	if err != nil {
		return nil, err
	}
	if len(res.Examples) == 0 {
		return nil, nil
	}
	return res.Examples[0].Findings, nil
}

// conflicts compares the rule's own findings with the full catalog.
func conflicts(id string, own, all []console.PlaygroundFinding) []console.PlaygroundConflict {
	out := []console.PlaygroundConflict{}
	overlap := func(a, b console.PlaygroundFinding) bool { return a.Start < b.End && b.Start < a.End }
	for _, f := range own {
		won := false
		for _, g := range all {
			if g.RuleID == id && overlap(f, g) {
				won = true
				if g.Start != f.Start || g.End != f.End {
					out = append(out, console.PlaygroundConflict{Kind: console.ConflictMerged, RuleID: id, ByRule: mergedWith(id, g, all), Start: f.Start, End: f.End,
						Detail: fmt.Sprintf("the catalog masks %d..%d instead of %d..%d", g.Start, g.End, f.Start, f.End)})
				}
			}
		}
		for _, g := range all {
			if g.RuleID == id || !overlap(f, g) {
				continue
			}
			switch {
			case !won && !g.Observed:
				out = append(out, console.PlaygroundConflict{Kind: console.ConflictShadowed, RuleID: id, ByRule: g.RuleID, Start: f.Start, End: f.End,
					Detail: g.RuleID + " wins this span"})
			case g.EntityType != f.EntityType && !g.Observed:
				out = append(out, console.PlaygroundConflict{Kind: console.ConflictTypeMismatch, RuleID: id, ByRule: g.RuleID, Start: f.Start, End: f.End,
					Detail: fmt.Sprintf("%s finds %s, %s finds %s", id, f.EntityType, g.RuleID, g.EntityType)})
			}
		}
	}
	return out
}

func mergedWith(id string, f console.PlaygroundFinding, all []console.PlaygroundFinding) string {
	for _, g := range all {
		if g.RuleID != id && g.Start < f.End && f.Start < g.End {
			return g.RuleID
		}
	}
	return ""
}

// previewKeys is a process-local marker key for mask previews only.
type previewKeys struct{ key []byte }

func (k previewKeys) Current(context.Context, engine.Scope) (engine.KeyMaterial, error) {
	return engine.KeyMaterial{ID: "preview", Bytes: k.key}, nil
}

type eventCatcher struct {
	mu sync.Mutex
	ev []engine.Event
}

func (s *eventCatcher) Emit(_ context.Context, e engine.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ev = append(s.ev, e)
	return nil
}

// trip is one sample masked and restored by a real exchange.
type trip struct {
	replacements map[[2]int]string // replacement by source span
	modes        map[[2]int]string // mask mode by source span
	masked       string
	restored     string
	ok           bool
}

// previewChat wraps text as the only message of a chat request.
func previewChat(text string) ([]byte, error) {
	return json.Marshal(map[string]any{"model": "preview", "messages": []any{map[string]any{"role": "user", "content": text}}})
}

// previewAnswer is a chat completion whose answer is text.
func previewAnswer(text string) ([]byte, error) {
	return json.Marshal(map[string]any{"id": "preview", "object": "chat.completion", "model": "preview",
		"choices": []any{map[string]any{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": text}}}})
}

// roundTrip masks sample as a chat request with p, returns each replacement
// by source span, and restores the masked text as the provider's answer.
func (c *Controller) roundTrip(ctx context.Context, p *engine.Policy, sample string) trip {
	out := trip{replacements: map[[2]int]string{}, modes: map[[2]int]string{}}
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	sink := &eventCatcher{}
	e, err := engine.New(p, engine.Options{}, engine.Dependencies{Keys: previewKeys{k}, Events: sink})
	if err != nil {
		return out
	}
	defer e.Close(context.WithoutCancel(ctx))
	body, err := previewChat(sample)
	if err != nil {
		return out
	}
	begin := e.Begin(ctx, engine.BeginRequest{Scope: engine.Scope{Tenant: "preview", Client: "preview"}, Format: engine.OpenAIChat,
		Operation: engine.Generate, EndpointID: engine.CompatibleEndpoint})
	if begin.Fault != nil || begin.Exchange == nil {
		return out
	}
	x := begin.Exchange
	res := x.Mask(ctx, engine.Document{Format: engine.OpenAIChat, Operation: engine.Generate, Body: body})
	if res.Fault == nil {
		var req struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if json.Unmarshal(res.Body, &req) == nil && len(req.Messages) == 1 {
			out.masked = req.Messages[0].Content
			if answer, err := previewAnswer(out.masked); err == nil {
				back := x.Restore(ctx, engine.ResponseInfo{Format: engine.OpenAIChat, StatusCode: 200, Framing: engine.JSONDocument, MediaType: "application/json"}, answer)
				var resp struct {
					Choices []struct {
						Message struct {
							Content string `json:"content"`
						} `json:"message"`
					} `json:"choices"`
				}
				if back.Fault == nil && json.Unmarshal(back.Body, &resp) == nil && len(resp.Choices) == 1 {
					out.restored, out.ok = resp.Choices[0].Message.Content, true
				}
			}
		}
	}
	x.Finish(ctx, engine.Delivery{Outcome: engine.DeliveryRejected})
	sink.mu.Lock()
	defer sink.mu.Unlock()
	for _, ev := range sink.ev {
		for _, f := range ev.Findings {
			if sp, ok := spanOf(f); ok && f.Direction == "request" && !f.Observed && f.Replacement != "" {
				out.replacements[[2]int{sp.Start, sp.End}] = f.Replacement
			}
		}
	}
	return out
}

// HealthAudit audits the current default policy.
func (c *Controller) HealthAudit(ctx context.Context, includeDisabled, runCost bool) (engine.AuditReport, error) {
	rep, err := engine.AuditCatalog(ctx, c.Current().DefaultPolicy, engine.AuditOptions{IncludeDisabled: includeDisabled, RunCostBench: runCost})
	if err != nil {
		return engine.AuditReport{}, mapError(err)
	}
	return rep, nil
}
