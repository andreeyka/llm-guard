package inspector

import (
	"cmp"
	"context"

	"github.com/andreeyka/llm-guard/console/endpoints"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/engine/detect"
	"github.com/andreeyka/llm-guard/engine/domain"
	"github.com/andreeyka/llm-guard/engine/protocol"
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

// Each catalog and its observer walk the same parsed body with their own
// active rules, reading the same fields as the proxy.
func scanReplayFields(ctx context.Context, doc protocol.RequestDocument, format domain.WireFormat, endpoint string, engine *detect.Engine,
	record func(path, text string, findings []domain.Finding, err error)) error {
	_, err := doc.RedactFields(format, func(f protocol.Field) ([]domain.BodyEdit, error) {
		var budget domain.WorkBudget
		res, err := engine.DetectField(ctx, f.Text, &budget, detect.FieldContext{Endpoint: endpoint, Path: f.Path, Key: f.Key, Structure: f.Structure})
		record(f.Path, f.Text, res.Findings, err)
		return nil, ctx.Err()
	})
	return err
}

type replayField struct {
	path, text string
	failed     bool
	result     [2]replayFindings
}

func (h handlers) compareReplay(ctx context.Context, doc protocol.RequestDocument, rec journal.Record, before, after replayEngine, counts *replayCounts,
	visit func(flow, path, text string, old, next replayFindings)) {
	fields := map[string]*replayField{}
	var ordered []*replayField
	for side, catalog := range []replayEngine{before, after} {
		engines := []*detect.Engine{catalog.engine}
		if catalog.observe && catalog.engine.Observer() != nil {
			engines = append(engines, catalog.engine.Observer())
		}
		for i, engine := range engines {
			err := scanReplayFields(ctx, doc, domain.WireFormat(rec.Format), cmp.Or(rec.Endpoint, endpoints.CompatibleID), engine,
				func(path, text string, fs []domain.Finding, err error) {
					field := fields[path]
					if field == nil {
						field = &replayField{path: path, text: text}
						fields[path] = field
						ordered = append(ordered, field)
					}
					if err != nil {
						field.failed = true
					} else if i == 0 {
						field.result[side].masked = fs
					} else {
						field.result[side].observed = fs
					}
				})
			if err != nil {
				counts.Partial = true
				return
			}
		}
	}
	for _, f := range ordered {
		if f.failed {
			counts.Partial = true
			continue
		}
		counts.Fields++
		visit(rec.ID, f.path, f.text, f.result[0], f.result[1])
	}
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
			h.compareReplay(ctx, doc, rec, before, after, &out, visit)
		}
		if page.Next == "" {
			break
		}
		cursor = page.Next
	}
	return out, nil
}
