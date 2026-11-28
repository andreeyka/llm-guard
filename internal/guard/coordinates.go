package guard

import (
	"context"
	"strings"

	"llm-guard/internal/alias"
	"llm-guard/internal/detect"
	"llm-guard/internal/domain"
	"llm-guard/internal/protocol"
)

// Tool coordinates keep JSON number types on the wire. Resolve only a full
// point, so a coincidental number in another property can never be restored.
func (t *Turn) configureCoordinates(ctx context.Context, doc *protocol.RequestDocument, engine *detect.Engine, mode domain.Mode, budget *domain.WorkBudget, hits *[]domain.Occurrence) {
	if t.MaskStyle != "enhanced" || mode != domain.Mask && !engine.IsObserver() {
		return
	}
	policy := engine.StructuredPolicy("coordinates_decimal", domain.EntityTypeCoordinates)
	if policy == nil {
		return
	}
	doc.BoundingBox = t.maskBoundingBox(ctx, policy, engine.IsObserver(), budget, hits)
	doc.CoordinateAxis = func(paths protocol.CoordinatePaths, point [2]string, axis int) (string, error) {
		allowed, err := policy.AllowsPoint(t.endpoint, paths.All, point, budget)
		if err != nil || !allowed {
			return "", err
		}
		encoded := point[0] + ", " + point[1]
		if _, already := t.Snapshot.Pairs.Lookup(domain.Placeholder(alias.CanonicalPoint(point[0], point[1]))); already {
			return "", nil
		}
		if err := budget.ChargeCandidates(1); err != nil {
			return "", err
		}
		if err := budget.ChargeOccurrences(1); err != nil {
			return "", err
		}
		if engine.IsObserver() {
			// An identity edit projects the observed axis to its actual wire span.
			*hits = append(*hits, coordinateHit(paths.Axis[axis], point[axis], point[axis], ""))
			return point[axis], nil
		}
		original, err := domain.NewSecretText(encoded)
		if err != nil {
			return "", err
		}
		token, err := t.Mint(ctx, domain.Value{Type: domain.EntityTypeCoordinates, Category: domain.CategoryPII, Original: original})
		if err != nil {
			return "", err
		}
		fields := strings.Split(string(token), ",")
		if len(fields) != 2 {
			return "", &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
		replacement := strings.TrimSpace(fields[axis])
		*hits = append(*hits, coordinateHit(paths.Axis[axis], point[axis], replacement, token))
		return replacement, nil
	}
}

func (t *Turn) RestoreCoordinates() bool { return t.MaskStyle == "enhanced" }

func coordinateHit(path, raw, replacement string, key domain.Placeholder) domain.Occurrence {
	value, _ := domain.NewSecretText(raw)
	return domain.Occurrence{
		Direction: "request", Path: path, Type: domain.EntityTypeCoordinates, RuleID: "coordinates_decimal",
		Original: value, Replacement: domain.Placeholder(replacement), PairKey: key,
		Decoded: domain.Span{End: domain.ByteOffset(len(raw))},
	}
}
