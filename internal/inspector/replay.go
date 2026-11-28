package inspector

import (
	"cmp"
	"context"
	"strconv"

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

// Each catalog and its observer walk the same parsed body with their own
// active rules. For example, a quoted latitude is an ordinary tool string
// when a catalog disables structured coordinates.
func scanReplayFields(ctx context.Context, doc protocol.RequestDocument, format domain.WireFormat, endpoint string, engine *detect.Engine, enhanced bool,
	record func(path, text string, findings []domain.Finding, err error)) error {
	scan := func(path, key, text string) ([]domain.BodyEdit, error) {
		field := detect.FieldContext{Endpoint: endpoint, Path: path}
		var budget domain.WorkBudget
		res, handled, err := engine.DetectNamedArgument(ctx, key, text, enhanced, &budget, field)
		if err == nil && !handled {
			res, err = engine.DetectField(ctx, text, &budget, field)
		}
		record(path, text, res.Findings, err)
		return nil, ctx.Err()
	}
	doc.ArgumentString = scan
	if enhanced {
		const rule = "coordinates_decimal"
		if policy := engine.StructuredPolicy(rule, domain.EntityTypeCoordinates); policy != nil {
			axis := func(path, text string, allowed bool, err error) {
				var found []domain.Finding
				if allowed {
					found = []domain.Finding{{RuleID: rule, Type: domain.EntityTypeCoordinates, Span: domain.Span{End: domain.ByteOffset(len(text))}}}
				}
				record(path, text, found, err)
			}
			doc.CoordinateAxis = func(paths protocol.CoordinatePaths, point [2]string, i int) (string, error) {
				allowed, err := policy.AllowsPoint(endpoint, paths.All, point, &domain.WorkBudget{})
				axis(paths.Axis[i], point[i], allowed, err)
				return "", ctx.Err()
			}
			doc.BoundingBox = func(path string, values []string) ([]string, error) {
				allowed, err := policy.AllowsBox(endpoint, path, values, &domain.WorkBudget{})
				for i, value := range values {
					if i%(len(values)/2) != 2 {
						axis(path+"/"+strconv.Itoa(i), value, allowed, err)
					}
				}
				return nil, ctx.Err()
			}
		}
	}
	_, err := doc.RedactFields(format, func(path, text string) ([]domain.BodyEdit, error) { return scan(path, "", text) })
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
			err := scanReplayFields(ctx, doc, domain.WireFormat(rec.Format), cmp.Or(rec.Endpoint, endpoints.CompatibleID), engine, h.enhanced,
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
