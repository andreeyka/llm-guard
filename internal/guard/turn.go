package guard

import (
	"context"
	"llm-guard/internal/detect"
	"llm-guard/internal/domain"
	"llm-guard/internal/payload"
	"llm-guard/internal/placeholder"
	"llm-guard/internal/protocol"
	"llm-guard/internal/state"
	"sort"
	"strconv"
)

type Turn struct {
	ExchangeID, RuleVersion string
	Occurrences             []domain.Occurrence
	Key                     domain.SessionKey
	Snapshot                state.Snapshot
}

func (t *Turn) Mint(ctx context.Context, v domain.Value) (domain.Placeholder, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	token, e := placeholder.ForValue(t.Key, v)
	if e != nil {
		return "", e
	}
	return token, t.Snapshot.Pairs.Remember(token, v.Original)
}
func (t *Turn) Resolve(ctx context.Context, k domain.Placeholder) (domain.SecretText, bool, error) {
	v, ok := t.Snapshot.Pairs.Lookup(k)
	return v, ok, ctx.Err()
}
func (t *Turn) Mask(ctx context.Context, engine *detect.Engine, mode domain.Mode, format domain.WireFormat, body []byte) ([]byte, error) {
	doc, err := protocol.PrepareRequestDocument(body)
	if err != nil {
		return nil, err
	}
	stage := *t
	stage.Snapshot.Pairs = t.Snapshot.Pairs.Clone()
	var budget domain.WorkBudget
	var hits []domain.Occurrence
	result, err := doc.RedactFields(format, func(path, s string) ([]domain.BodyEdit, error) {
		edits, found, e := payload.TransformField(ctx, engine, mode, &stage, path, s, &budget)
		hits = append(hits, found...)
		return edits, e
	})
	if err != nil {
		return nil, err
	}
	out := body
	if len(result.Edits) > 0 {
		out, err = protocol.ApplyBodyEdits(body, result.Edits)
		if err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for i, e := range result.Edits {
		hits[i].Source = domain.Span{Start: domain.ByteOffset(e.Start), End: domain.ByteOffset(e.End)}
		hits[i].Result.End = domain.ByteOffset(len(e.Replacement))
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].Source.Start < hits[j].Source.Start })
	var shift domain.ByteOffset
	for i := range hits {
		o := &hits[i]
		o.ID = "q" + strconv.Itoa(len(t.Occurrences)+i+1)
		o.Result.Start = o.Source.Start + shift
		o.Result.End += o.Result.Start
		shift = o.Result.End - o.Source.End
		if mode == domain.Mask {
			stage.Snapshot.Pairs.Attribute(o.Replacement, state.PairSource{Origin: domain.Origin{ExchangeID: t.ExchangeID, OccurrenceID: o.ID, RuleVersion: t.RuleVersion}, RuleID: o.RuleID, Type: o.Type})
		}
	}
	t.Occurrences = append(t.Occurrences, hits...)
	t.Snapshot = stage.Snapshot
	return out, nil
}

// Observe scans a private turn. Returned matches describe the proposed mask,
// and leave the caller's pair ownership and applied occurrences untouched.
func (t *Turn) Observe(ctx context.Context, engine *detect.Engine, format domain.WireFormat, body []byte) ([]domain.Occurrence, error) {
	stage := *t
	stage.Occurrences = nil
	_, err := stage.Mask(ctx, engine, domain.Mask, format, body)
	return stage.Occurrences, err
}

func (t *Turn) PairOrigin(k domain.Placeholder) (domain.RuleID, domain.EntityType, *domain.Origin) {
	source, ok := t.Snapshot.Pairs.Source(k)
	if !ok {
		return "", "", nil
	}
	if source.Origin.ExchangeID == "" {
		return source.RuleID, source.Type, nil
	}
	return source.RuleID, source.Type, &source.Origin
}
