package guard

import (
	"context"
	"llm-guard/internal/detect"
	"llm-guard/internal/domain"
	"llm-guard/internal/payload"
	"llm-guard/internal/placeholder"
	"llm-guard/internal/protocol"
	"llm-guard/internal/state"
)

type Turn struct {
	Key      domain.SessionKey
	Snapshot state.Snapshot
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
	result, err := doc.Redact(format, func(s string) ([]domain.BodyEdit, error) {
		return payload.TransformTextWithBudget(ctx, engine, mode, &stage, s, &budget)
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
	t.Snapshot = stage.Snapshot
	return out, nil
}
