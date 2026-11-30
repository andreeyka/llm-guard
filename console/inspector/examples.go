package inspector

import (
	"context"
	"database/sql"
	"errors"
	"github.com/andreeyka/llm-guard/console"
	"net/http"
	"slices"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/andreeyka/llm-guard/console/evaluation"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/engine/catalog"
	"github.com/andreeyka/llm-guard/engine/domain"
)

const exampleByteLimit = 4096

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

func (h handlers) hitSnippet(w http.ResponseWriter, r *http.Request) {
	res, p := h.snippet(r.Context(), r.PathValue("flow"), r.PathValue("hit"))
	if p != nil {
		if p.kind == "" {
			send(w, nil, p.ServiceError)
			return
		}
		_, status := console.ProblemFor(p.ServiceError)
		writeProblem(w, status, ruleProblem{Kind: p.kind, Message: p.Message})
		return
	}
	send(w, res, nil)
}

// snippet derives an editor example around a recorded request hit: the value
// itself for a rule hiding the whole match, else the context the engine needs
// to find it again, never bytes of other findings.
func (h handlers) snippet(ctx context.Context, flow, hitID string) (snippetResult, *snippetProblem) {
	const noOriginal = "Фрагмент недоступен. Для него нужны сохранённые оригиналы и тела запросов."
	unavailable := func(message string) *snippetProblem {
		return snippetFailure(console.ErrNotFound, "snippet_unavailable", message)
	}
	if !h.analytics.examples {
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
	snap := h.control.Snapshot()
	rule, ok := snap.Rule(domain.RuleID(hit.RuleID))
	if !ok {
		return snippetResult{}, unavailable("Правила больше нет в каталоге.")
	}
	// Promotions describe what was found then, including after a rule
	// changed from a compound layout to hiding the whole value.
	historical := hit.Revision == snap.Revision
	if hit.Revision != "" && !historical {
		src, err := h.reader.RuleVersion(ctx, hit.RuleID, hit.Revision)
		if err == nil {
			rule, err = catalog.DecodeRule([]byte(src))
			historical = err == nil && string(rule.ID) == hit.RuleID
		}
	}
	layout := rule.Layout
	whole := historical && layout.Format == "" && len(layout.Parts) == 1 && layout.Parts[0].Hide != nil && layout.Parts[0].Hide.Capture == catalog.CaptureValue
	text := hit.Original
	if !whole {
		if !rec.OriginalRequest.Available || rec.OriginalRequest.Text == "" || rec.OriginalRequest.Truncated || hit.Path == "" || hit.DecodedEnd <= hit.DecodedStart {
			return snippetResult{}, unavailable(noOriginal)
		}
		text, err = h.exampleAround(ctx, rec, hit, rule, historical)
		if evaluation.NotImplemented(err) {
			return snippetResult{}, snippetFailure(console.ErrNotImplemented, "evaluation_unavailable", "Фрагмент недоступен: движок пока не выполняет оценку правил.")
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
func (h handlers) exampleAround(ctx context.Context, rec journal.Record, hit journal.Hit, rule catalog.Rule, historical bool) (string, error) {
	snap := h.control.Snapshot()
	current, err := h.eval.Policy(ctx, snap.Revision, snap.Spec())
	if err != nil {
		return "", err
	}
	doc, endpoint := requestDocument(rec)
	req := &engine.HitExampleRequest{Document: doc, EndpointID: endpoint, Path: hit.Path, RuleID: hit.RuleID,
		Hit: engine.Span{Start: hit.DecodedStart, End: hit.DecodedEnd}, ContextBytes: exampleByteLimit}
	if historical {
		if req.RuleYAML, err = yaml.Marshal(rule); err != nil {
			return "", err
		}
	}
	res, err := h.eval.Evaluate(ctx, current, engine.EvaluationRequest{Kind: engine.EvaluateExamples, Capture: replayCapture,
		Examples: &engine.ExamplesRequest{RuleID: hit.RuleID, Hit: req}})
	if err != nil {
		return "", err
	}
	if res.HitExample == nil || !res.HitExample.Available {
		return "", nil
	}
	return res.HitExample.Text, nil
}
