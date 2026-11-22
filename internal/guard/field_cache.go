package guard

import (
	"context"
	"slices"

	"llm-guard/internal/detect"
	"llm-guard/internal/domain"
	"llm-guard/internal/payload"
)

type fieldRecord struct {
	findings []domain.Finding
	cost     domain.WorkLimits
}

func (t *Turn) transformField(ctx context.Context, engine *detect.Engine, mode domain.Mode, stage *Turn, path, text string, budget *domain.WorkBudget) ([]domain.BodyEdit, []domain.Occurrence, error) {
	scan := func(ctx context.Context, text string, b *domain.WorkBudget) (domain.ScanResult, error) {
		var id [32]byte
		useCache := t.cache != nil && mode == domain.Mask
		if useCache {
			if err := b.ChargeFieldHash(len(text)); err != nil {
				return domain.ScanResult{}, err
			}
			batch := t.batch()
			if batch.fieldHasher == nil {
				batch.fieldHasher = t.cache.hasher(t.Key, t.revision, t.cacheFormat, "field")
			}
			h := batch.fieldHasher
			h.Reset()
			h.Write([]byte(text))
			h.Sum(id[:0])
			if record, ok := t.cached(id).(*fieldRecord); ok {
				return domain.ScanResult{Findings: record.findings}, b.Replay(record.cost)
			}
		}
		before := b.Used()
		result, err := engine.DetectWithBudget(ctx, text, b)
		if err == nil && useCache {
			// Findings only refer to catalog-owned identifiers and offsets. Cloning
			// detaches their backing array from detector scratch and excess capacity.
			size := int64(192) + 96*int64(len(result.Findings))
			// An entry can outlive its catalog after SIGHUP.
			for _, f := range result.Findings {
				size += int64(len(f.RuleID))
			}
			if size > int64(t.cache.limits.MaxBytes) {
				return result, nil
			}
			record := &fieldRecord{cost: b.Used().Delta(before)}
			if t.retain(id, record, int(size)) {
				record.findings = slices.Clone(result.Findings)
			}
		}
		return result, err
	}
	return payload.TransformFieldWithDetector(ctx, scan, mode, stage, path, text, budget)
}
