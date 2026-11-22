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
	if err := mode.Validate(); err != nil {
		return nil, err
	}
	scan, err := engine.DetectWithBudget(ctx, text, budget)
	if err != nil {
		return nil, err
	}
	var edits []domain.BodyEdit
	for _, f := range scan.Findings {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		start, end := int(f.Span.Start), int(f.Span.End)
		replacement := "[" + strings.ToUpper(string(f.Type)) + "]"
		if mode == domain.Mask {
			original, err := domain.NewSecretText(text[start:end])
			if err != nil {
				return nil, err
			}
			token, err := minter.Mint(ctx, domain.Value{Type: f.Type, Category: f.Category, Original: original})
			if err != nil {
				return nil, err
			}
			replacement = string(token)
		}
		edits = append(edits, domain.BodyEdit{Start: start, End: end, Replacement: replacement})
	}
	return edits, nil
}
