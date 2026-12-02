package inspector

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"github.com/andreeyka/llm-guard/console"
	yaml "gopkg.in/yaml.v3"

	"slices"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/console/endpoints"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/engine/rules"
)

const exampleByteLimit = 4096

// snippetCapture lets the engine return the snippet text (reveal only).
var snippetCapture = engine.CapturePolicy{Mode: engine.CaptureOriginals, MaxBodyBytes: journal.BodyLimit, MaxFindings: journal.HitLimit, IncludeFindingValues: true}

type snippetResult struct {
	Text  string `json:"text"`
	Rule  string `json:"rule"`
	Value string `json:"value"`
}

// snippetProblem is a refused snippet: a contract error with the editor's
// problem kind for the legacy transport.
type snippetProblem struct {
	*console.ServiceError
	kind string
}

func snippetFailure(kind error, problem, message string) *snippetProblem {
	return &snippetProblem{ServiceError: &console.ServiceError{Kind: kind, Message: message}, kind: problem}
}

// snippet derives an editor example around a recorded request hit: the value
// itself for a rule hiding the whole match, else the context the engine needs
// to find it again, never bytes of other findings.
func (h handlers) snippet(ctx context.Context, flow, hitID string) (snippetResult, *snippetProblem) {
	const noOriginal = "Фрагмент недоступен. Для него нужны сохранённые оригиналы и тела запросов."
	unavailable := func(message string) *snippetProblem {
		return snippetFailure(console.ErrNotFound, "snippet_unavailable", message)
	}
	if !h.analytics.examples || !h.analytics.bodies {
		return snippetResult{}, unavailable(noOriginal)
	}
	rec, err := h.reader.Flow(ctx, flow)
	if errors.Is(err, sql.ErrNoRows) {
		return snippetResult{}, unavailable("Обмен уже недоступен. Выберите другое срабатывание.")
	}
	if err != nil {
		return snippetResult{}, &snippetProblem{ServiceError: &console.ServiceError{Kind: console.ErrUnavailable, Message: "journal unavailable"}}
	}
	if rec.OriginalsOmitted || rec.BodiesOmitted {
		return snippetResult{}, unavailable(noOriginal)
	}
	idx := slices.IndexFunc(rec.Hits, func(hit journal.Hit) bool {
		return hit.ID == hitID && hit.Direction == "request" && hit.Original != "" && hit.Value != ""
	})
	if idx < 0 {
		return snippetResult{}, unavailable("Исходное значение срабатывания недоступно. Выберите другое срабатывание запроса.")
	}
	hit := rec.Hits[idx]
	if len(hit.Original) > exampleByteLimit {
		return snippetResult{}, snippetFailure(console.ErrBudget, "example_limit", "Исходное значение длиннее 4096 байт. Для примера выберите более короткое срабатывание.")
	}
	bundle := h.policy.Current()
	rule, err := rules.DecodeRule([]byte(bundle.RuleSources()[hit.RuleID]))
	if err != nil {
		return snippetResult{}, unavailable("Правила больше нет в каталоге.")
	}
	// Snippets describe what was found then, including after a rule
	// changed from a compound layout to hiding the whole value.
	historical := hit.Revision == string(bundle.DefaultPolicy.Revision())
	if hit.Revision != "" && !historical {
		src, err := h.reader.RuleVersion(ctx, hit.RuleID, hit.Revision)
		if err == nil {
			rule, err = rules.DecodeRule([]byte(src))
			historical = err == nil && string(rule.ID) == hit.RuleID
		}
	}
	layout := rule.Layout
	whole := historical && layout.Format == "" && len(layout.Parts) == 1 && layout.Parts[0].Hide != nil && layout.Parts[0].Hide.Capture == rules.CaptureValue
	text := hit.Original
	if !whole {
		if !rec.OriginalRequest.Available || rec.OriginalRequest.Text == "" || rec.OriginalRequest.Truncated || hit.Path == "" || hit.DecodedEnd <= hit.DecodedStart {
			return snippetResult{}, unavailable(noOriginal)
		}
		text, err = h.exampleAround(ctx, rec, hit, rule, historical)
		if err != nil {
			return snippetResult{}, snippetFailure(console.ErrUnavailable, "evaluation_unavailable", "Фрагмент недоступен: движок не выполнил оценку правила.")
		}
	}
	if text == "" || len(text) > exampleByteLimit || !utf8.ValidString(text) {
		return snippetResult{}, unavailable("Не удалось выделить пример до 4096 байт по координатам срабатывания. Добавьте пример в редакторе.")
	}
	return snippetResult{Text: text, Rule: hit.RuleID, Value: hit.Value}, nil
}

// exampleAround asks the engine for the smallest context around the decoded
// hit that the rule still finds, without bytes of other findings. The engine
// walks the saved request itself; a historical rule is evaluated in isolation.
func (h handlers) exampleAround(ctx context.Context, rec journal.Record, hit journal.Hit, rule rules.Rule, historical bool) (string, error) {
	current := h.policy.Current().DefaultPolicy
	doc := engine.Document{Format: engine.Format(rec.Format), Operation: engine.Generate, Body: []byte(rec.OriginalRequest.Text)}
	endpoint := cmp.Or(rec.Endpoint, endpoints.CompatibleID)
	var err error
	req := &engine.HitExampleRequest{Document: doc, EndpointID: endpoint, Path: hit.Path, RuleID: hit.RuleID,
		Hit: engine.Span{Start: hit.DecodedStart, End: hit.DecodedEnd}, ContextBytes: exampleByteLimit}
	if historical {
		if req.RuleYAML, err = yaml.Marshal(rule); err != nil {
			return "", err
		}
	}
	res, err := h.policy.Evaluate(ctx, current, engine.EvaluationRequest{Kind: engine.EvaluateExamples, Capture: snippetCapture,
		Examples: &engine.ExamplesRequest{RuleID: hit.RuleID, Hit: req}})
	if err != nil {
		return "", err
	}
	if res.HitExample == nil || !res.HitExample.Available {
		return "", nil
	}
	return res.HitExample.Text, nil
}
