package guard

import (
	"context"

	"llm-guard/internal/detect"
	"llm-guard/internal/domain"
	"llm-guard/internal/payload"
	"llm-guard/internal/protocol"
)

// Both document and fragment walkers supply the same member-name context.
func (t *Turn) fieldTransforms(ctx context.Context, engine *detect.Engine, mode domain.Mode, stage *Turn, budget *domain.WorkBudget, hits *[]domain.Occurrence, shadowed *[]domain.Shadowed) (func(string, string) ([]domain.BodyEdit, error), protocol.ArgumentTransform) {
	transform := func(path, text string) ([]domain.BodyEdit, error) {
		edits, found, err := t.transformField(ctx, engine, mode, stage, path, text, budget, shadowed)
		*hits = append(*hits, found...)
		return edits, err
	}
	argument := func(path, key, text string) ([]domain.BodyEdit, error) {
		edits, found, handled, err := stage.maskNamedArgument(ctx, engine, mode, path, key, text, budget, shadowed)
		if err != nil || handled {
			*hits = append(*hits, found...)
			return edits, err
		}
		return transform(path, text)
	}
	return transform, argument
}

func (t *Turn) maskNamedArgument(ctx context.Context, engine *detect.Engine, mode domain.Mode, path, key, text string, budget *domain.WorkBudget, shadowed *[]domain.Shadowed) ([]domain.BodyEdit, []domain.Occurrence, bool, error) {
	field := detect.FieldContext{Endpoint: t.endpoint, Path: path}
	// ObserveRules uses redaction on a private turn to record the same fields
	// an enforced rule would mask without creating any reversible aliases.
	result, handled, err := engine.DetectNamedArgument(ctx, key, text, t.MaskStyle == "enhanced", budget, field)
	if err != nil || !handled {
		return nil, nil, false, err
	}
	mergeShadowed(shadowed, result.Lost)
	scan := func(_ context.Context, value string, b *domain.WorkBudget) (domain.ScanResult, error) {
		if t.inputAliases != nil && (mode == domain.Mask || engine.IsObserver()) {
			return protectAliasSpans(value, t.inputAliases, result, b)
		}
		return result, nil
	}
	edits, hits, err := payload.TransformFieldWithDetector(ctx, scan, mode, t, path, text, budget)
	return edits, hits, true, err
}
