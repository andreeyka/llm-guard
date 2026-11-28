package inspector

import (
	"cmp"
	"context"

	"llm-guard/internal/detect"
	"llm-guard/internal/domain"
	"llm-guard/internal/endpoints"
	"llm-guard/internal/journal"
	"llm-guard/internal/protocol"
)

type replayCounts struct {
	Available bool `json:"available"`
	Flows     int  `json:"flows"`
	Fields    int  `json:"fields"`
	Skipped   int  `json:"skipped"`
	Partial   bool `json:"partial"`
}

type replayEngine struct {
	engine  *detect.Engine
	observe bool
}

type replayFindings struct {
	masked, observed []domain.Finding
}

func (e replayEngine) scan(ctx context.Context, text string, field detect.FieldContext) (replayFindings, error) {
	res, err := e.engine.DetectField(ctx, text, &domain.WorkBudget{}, field)
	findings := replayFindings{masked: res.Findings}
	if err == nil && e.observe && e.engine.Observer() != nil {
		res, err = e.engine.Observer().DetectField(ctx, text, &domain.WorkBudget{}, field)
		findings.observed = res.Findings
	}
	return findings, err
}

// replay compares both catalogs on the same fields using the inspector's privacy-filtered reader.
func (h handlers) replay(ctx context.Context, limit int, before, after replayEngine,
	visit func(flow, path, text string, old, next replayFindings)) (replayCounts, error) {
	var out replayCounts
	if h.hideReplay || h.reader == nil {
		return out, nil
	}
	if limit <= 0 {
		limit = 200
	}
	limit = min(limit, maxBacktest)
	ctx, cancel := context.WithTimeout(ctx, backtestBudget)
	defer cancel()
	cursor := ""
	for out.Flows+out.Skipped < limit {
		page, err := h.reader.Flows(ctx, journal.FlowQuery{Limit: min(journal.MaxPage, limit-out.Flows-out.Skipped), Cursor: cursor})
		if err != nil {
			if ctx.Err() != nil {
				out.Partial = true
				return out, nil
			}
			return out, err
		}
		for _, row := range page.Items {
			if ctx.Err() != nil {
				out.Partial = true
				return out, nil
			}
			rec, err := h.reader.Flow(ctx, row.ID)
			if ctx.Err() != nil {
				out.Partial = true
				return out, nil
			}
			body := rec.OriginalRequest
			if err != nil || !body.Available || body.Truncated || body.Text == "" {
				out.Skipped++
				continue
			}
			doc, err := protocol.PrepareRequestDocument([]byte(body.Text))
			if err != nil {
				out.Skipped++
				continue
			}
			out.Available = true
			out.Flows++
			_, err = doc.RedactFields(domain.WireFormat(rec.Format), func(path, text string) ([]domain.BodyEdit, error) {
				field := detect.FieldContext{Endpoint: cmp.Or(rec.Endpoint, endpoints.CompatibleID), Path: path}
				old, err := before.scan(ctx, text, field)
				if err != nil {
					out.Partial = true
					return nil, ctx.Err()
				}
				next, err := after.scan(ctx, text, field)
				if err != nil {
					out.Partial = true
					return nil, ctx.Err()
				}
				out.Fields++
				visit(row.ID, path, text, old, next)
				return nil, nil
			})
			if err != nil {
				out.Partial = true
			}
		}
		if page.Next == "" {
			break
		}
		cursor = page.Next
	}
	return out, nil
}
