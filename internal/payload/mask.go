package payload

import (
	"context"
	"llm-guard/internal/detect"
	"llm-guard/internal/domain"
	"strings"
)

type Minter interface {
	Mint(context.Context, domain.Value) (domain.Placeholder, error)
}

func TransformTextWithBudget(ctx context.Context, engine *detect.Engine, mode domain.Mode, minter Minter, text string, budget *domain.WorkBudget) ([]domain.BodyEdit, error) {
	edits, _, err := TransformField(ctx, engine, mode, minter, "", text, budget)
	return edits, err
}

func TransformField(ctx context.Context, engine *detect.Engine, mode domain.Mode, minter Minter, path, text string, budget *domain.WorkBudget) ([]domain.BodyEdit, []domain.Occurrence, error) {
	if err := mode.Validate(); err != nil {
		return nil, nil, err
	}
	scan, err := engine.DetectWithBudget(ctx, text, budget)
	if err != nil {
		return nil, nil, err
	}
	var edits []domain.BodyEdit
	var hits []domain.Occurrence
	for _, f := range scan.Findings {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		start, end := int(f.Span.Start), int(f.Span.End)
		replacement := "[" + strings.ToUpper(string(f.Type)) + "]"
		original, err := domain.NewSecretText(text[start:end])
		if err != nil {
			return nil, nil, err
		}
		if mode == domain.Mask {
			token, err := minter.Mint(ctx, domain.Value{Type: f.Type, Category: f.Category, Original: original})
			if err != nil {
				return nil, nil, err
			}
			replacement = string(token)
		}
		hits = append(hits, domain.Occurrence{Direction: "request", Path: path, RuleID: f.RuleID, Type: f.Type, Decoded: f.Span, Original: original, Replacement: domain.Placeholder(replacement)})
		edits = append(edits, domain.BodyEdit{Start: start, End: end, Replacement: replacement})
	}
	return edits, hits, nil
}
