package inspector

import (
	"context"
	"database/sql"
	"errors"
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

func (h handlers) hitSnippet(w http.ResponseWriter, r *http.Request) {
	unavailable := func(message string) {
		writeProblem(w, http.StatusNotFound, ruleProblem{Kind: "snippet_unavailable", Message: message})
	}
	const noOriginal = "Фрагмент недоступен. Для него нужны сохранённые оригиналы и тела запросов."
	if !h.analytics.examples {
		unavailable(noOriginal)
		return
	}
	ctx := r.Context()
	rec, err := h.reader.Flow(ctx, r.PathValue("flow"))
	if errors.Is(err, sql.ErrNoRows) {
		unavailable("Обмен уже недоступен. Выберите другое срабатывание.")
		return
	}
	if err != nil {
		send(w, nil, err)
		return
	}
	if rec.OriginalsOmitted || rec.BodiesOmitted {
		unavailable(noOriginal)
		return
	}
	idx := slices.IndexFunc(rec.Hits, func(hit journal.Hit) bool {
		return hit.ID == r.PathValue("hit") && hit.Direction == "request" && hit.Original != "" && hit.Value != ""
	})
	if idx < 0 {
		unavailable("Исходное значение срабатывания недоступно. Выберите другое срабатывание запроса.")
		return
	}
	hit := rec.Hits[idx]
	if len(hit.Original) > exampleByteLimit {
		writeProblem(w, http.StatusUnprocessableEntity, ruleProblem{
			Kind: "example_limit", Message: "Исходное значение длиннее 4096 байт. Для примера выберите более короткое срабатывание.",
		})
		return
	}
	snap := h.control.Snapshot()
	rule, ok := snap.Rule(domain.RuleID(hit.RuleID))
	if !ok {
		unavailable("Правила больше нет в каталоге.")
		return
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
			unavailable(noOriginal)
			return
		}
		text, err = h.exampleAround(ctx, rec, hit, rule, historical)
		if evaluation.NotImplemented(err) {
			writeProblem(w, http.StatusNotImplemented, ruleProblem{Kind: "evaluation_unavailable", Message: "Фрагмент недоступен: движок пока не выполняет оценку правил."})
			return
		}
	}
	if text == "" || len(text) > exampleByteLimit || !utf8.ValidString(text) {
		unavailable("Не удалось выделить пример до 4096 байт по координатам срабатывания. Добавьте пример в редакторе.")
		return
	}
	send(w, struct {
		Text  string `json:"text"`
		Rule  string `json:"rule"`
		Value string `json:"value"`
	}{text, hit.RuleID, hit.Value}, nil)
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
