package inspector

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"unicode"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/engine/catalog"
	"github.com/andreeyka/llm-guard/engine/detect"
	"github.com/andreeyka/llm-guard/engine/domain"
	"github.com/andreeyka/llm-guard/engine/protocol"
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
		if !rec.OriginalRequest.Available || rec.OriginalRequest.Text == "" {
			unavailable(noOriginal)
			return
		}
		// Resolve the selected hit and its neighbours together. Readers can
		// share the record's backing slice, so keep all derived data local.
		hits := slices.Clone(rec.Hits)
		field := hitField(rec, hit.Path, hits)
		text = ""
		if field != "" {
			if historical {
				text = compoundExample(ctx, field, hits[idx], hits, rule)
			} else {
				text = fallbackExample(field, hits[idx], hits)
			}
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

// hitField uses the production protocol walker so nested JSON arguments,
// escaped characters and byte offsets map the same way as in the guard.
func hitField(rec journal.Record, path string, hits []journal.Hit) string {
	if rec.OriginalRequest.Truncated || path == "" {
		return ""
	}
	doc, err := protocol.PrepareRequestDocument([]byte(rec.OriginalRequest.Text))
	if err != nil {
		return ""
	}
	var field string
	var points []int
	res, err := doc.RedactFields(domain.WireFormat(rec.Format), func(f protocol.Field) ([]domain.BodyEdit, error) {
		// A structure has no text of its own: its hits name its numbers.
		if f.Path != path || f.Structure != "" {
			return nil, nil
		}
		text := f.Text
		field = text
		for _, h := range hits {
			if h.Path != path || h.Direction != "request" {
				continue
			}
			if h.DecodedStart == 0 && h.DecodedEnd == 0 {
				// Older records only know the raw offsets. Use every decoded
				// rune boundary to recover all such hits in one projection.
				points = points[:0]
				for i := range text {
					points = append(points, i)
				}
				points = append(points, len(text))
				break
			}
			points = append(points, h.DecodedStart, h.DecodedEnd)
		}
		slices.Sort(points)
		points = slices.Compact(points)
		edits := make([]domain.BodyEdit, len(points))
		for i, pos := range points {
			if pos < 0 || pos > len(text) || (pos < len(text) && !utf8.RuneStart(text[pos])) {
				return nil, nil
			}
			edits[i] = domain.BodyEdit{Start: pos, End: pos}
		}
		return edits, nil
	})
	if err != nil || len(points) == 0 || len(res.Edits) != len(points) {
		return ""
	}
	local := func(wire int) int {
		i, ok := slices.BinarySearchFunc(res.Edits, wire, func(e domain.BodyEdit, offset int) int { return cmp.Compare(e.Start, offset) })
		if !ok {
			return -1
		}
		return points[i]
	}
	for i := range hits {
		h := &hits[i]
		if h.Direction != "request" || h.Path != path {
			continue
		}
		start, end := local(h.Start), local(h.End)
		if start < 0 || end <= start || field[start:end] != h.Original {
			return ""
		}
		if (h.DecodedStart != 0 || h.DecodedEnd != 0) && (h.DecodedStart != start || h.DecodedEnd != end) {
			return ""
		}
		h.DecodedStart, h.DecodedEnd = start, end
	}
	return field
}

// If the historical pattern is gone, use only the word surrounding the
// verified hit. Never include another rule's adjoining value.
func fallbackExample(field string, hit journal.Hit, hits []journal.Hit) string {
	left, right := hit.DecodedStart, hit.DecodedEnd
	for left > 0 {
		r, n := utf8.DecodeLastRuneInString(field[:left])
		if unicode.IsSpace(r) || right-left+n > exampleByteLimit {
			break
		}
		left -= n
	}
	for right < len(field) {
		r, n := utf8.DecodeRuneInString(field[right:])
		if unicode.IsSpace(r) || right-left+n > exampleByteLimit {
			break
		}
		right += n
	}
	for _, other := range hits {
		if other.Direction != "request" || other.Path != hit.Path || other.RuleID == hit.RuleID {
			continue
		}
		switch {
		case other.DecodedEnd <= hit.DecodedStart:
			left = max(left, other.DecodedEnd)
		case other.DecodedStart >= hit.DecodedEnd:
			right = min(right, other.DecodedStart)
		case other.DecodedStart < hit.DecodedStart || other.DecodedEnd > hit.DecodedEnd:
			return ""
		}
	}
	return field[left:right]
}

// compoundExample starts with the historical regex match containing this
// specific hidden part. Expand only when a context-sensitive rule needs it.
func compoundExample(ctx context.Context, field string, hit journal.Hit, hits []journal.Hit, rule catalog.Rule) string {
	re, err := detect.CompilePattern(rule)
	if err != nil {
		return ""
	}
	for _, span := range re.FindAllStringIndex(field, -1) {
		if span[0] <= hit.DecodedStart && hit.DecodedEnd <= span[1] && span[1]-span[0] <= exampleByteLimit {
			return matchingContext(ctx, field, hit, hits, span[0], span[1], rule)
		}
	}
	return ""
}

func matchingContext(ctx context.Context, field string, hit journal.Hit, hits []journal.Hit, start, end int, rule catalog.Rule) string {
	lo, hi := 0, len(field)
	for _, other := range hits {
		if other.Direction != "request" || other.Path != hit.Path || other.ID == hit.ID {
			continue
		}
		switch {
		case other.DecodedEnd <= start:
			lo = max(lo, other.DecodedEnd)
		case other.DecodedStart >= end:
			hi = min(hi, other.DecodedStart)
		case other.RuleID != hit.RuleID && (other.DecodedStart < hit.DecodedStart || other.DecodedEnd > hit.DecodedEnd):
			// A different finding would expose additional sensitive bytes.
			return ""
		}
	}
	rule.Action = domain.Enforce
	engine, err := detect.New(catalog.Catalog{Rules: []catalog.Rule{rule}})
	if err != nil {
		return ""
	}
	remaining := exampleByteLimit - (end - start)
	for _, radius := range []int{0, 16, 64, 256, 1024, exampleByteLimit} {
		before := min(start-lo, radius, remaining/2)
		after := min(hi-end, radius, remaining-before)
		before = min(start-lo, radius, remaining-after)
		left, right := start-before, end+after
		for left < start && !utf8.RuneStart(field[left]) {
			left++
		}
		for right < len(field) && !utf8.RuneStart(field[right]) {
			right--
		}
		sample := field[left:right]
		result, err := engine.DetectSample(ctx, sample, rule.Field)
		if err != nil {
			return ""
		}
		for _, finding := range result.Findings {
			if int(finding.Span.Start)+left == hit.DecodedStart && int(finding.Span.End)+left == hit.DecodedEnd {
				return sample
			}
		}
		if left == lo && right == hi {
			break
		}
	}
	return ""
}
