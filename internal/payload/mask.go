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

// ContextMinter can use the preceding text to choose a grammatical form.
type ContextMinter interface {
	MintInContext(context.Context, domain.Value, string) (domain.Placeholder, error)
}

func TransformTextWithBudget(ctx context.Context, engine *detect.Engine, mode domain.Mode, minter Minter, text string, budget *domain.WorkBudget) ([]domain.BodyEdit, error) {
	edits, _, err := TransformField(ctx, engine, mode, minter, "", text, budget)
	return edits, err
}

func TransformField(ctx context.Context, engine *detect.Engine, mode domain.Mode, minter Minter, path, text string, budget *domain.WorkBudget) ([]domain.BodyEdit, []domain.Occurrence, error) {
	return TransformFieldWithDetector(ctx, engine.DetectWithBudget, mode, minter, path, text, budget)
}

func TransformFieldWithDetector(ctx context.Context, detectField func(context.Context, string, *domain.WorkBudget) (domain.ScanResult, error), mode domain.Mode, minter Minter, path, text string, budget *domain.WorkBudget) ([]domain.BodyEdit, []domain.Occurrence, error) {
	if err := mode.Validate(); err != nil {
		return nil, nil, err
	}
	scan, err := detectField(ctx, text, budget)
	if err != nil {
		return nil, nil, err
	}
	if err := budget.ChargeOccurrences(len(scan.Findings)); err != nil {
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
			value := domain.Value{Type: f.Type, Category: f.Category, Original: original}
			var token domain.Placeholder
			if contextual, ok := minter.(ContextMinter); ok {
				token, err = contextual.MintInContext(ctx, value, text[:start])
			} else {
				token, err = minter.Mint(ctx, value)
			}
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
