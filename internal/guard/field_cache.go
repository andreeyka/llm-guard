package guard

import (
	"context"
	"encoding/binary"
	"slices"

	"llm-guard/internal/detect"
	"llm-guard/internal/domain"
	"llm-guard/internal/payload"
)

type fieldRecord struct {
	result domain.ScanResult
	cost   domain.WorkLimits
}

func (t *Turn) transformField(ctx context.Context, engine *detect.Engine, mode domain.Mode, stage *Turn, path, text string, budget *domain.WorkBudget, shadowed *[]domain.Shadowed) ([]domain.BodyEdit, []domain.Occurrence, error) {
	scan := func(ctx context.Context, text string, b *domain.WorkBudget) (domain.ScanResult, error) {
		result, err := t.scanField(ctx, engine, mode, path, text, b)
		if err != nil {
			return result, err
		}
		mergeShadowed(shadowed, result.Lost)
		if t.inputAliases != nil && len(result.Findings) != 0 && (mode == domain.Mask || engine.IsObserver()) {
			return protectAliasSpans(text, t.inputAliases, result, b)
		}
		return result, nil
	}
	return payload.TransformFieldWithDetector(ctx, scan, mode, stage, path, text, budget)
}

func (t *Turn) scanField(ctx context.Context, engine *detect.Engine, mode domain.Mode, path, text string, b *domain.WorkBudget) (domain.ScanResult, error) {
	var id [32]byte
	useCache := t.cache != nil && mode == domain.Mask
	if useCache {
		size := len(text)
		scoped := engine.HasScope()
		if scoped {
			size += 8 + len(path)
		}
		if err := b.ChargeFieldHash(size); err != nil {
			return domain.ScanResult{}, err
		}
		batch := t.batch()
		if batch.fieldHasher == nil {
			selector := "field"
			if scoped {
				selector = "scoped-field:" + t.endpoint
			}
			batch.fieldHasher = t.cache.hasher(t.Key, t.revision, t.cacheFormat, selector)
		}
		h := batch.fieldHasher
		h.Reset()
		if scoped {
			// JSON keys and field values can contain arbitrary delimiters.
			var length [8]byte
			binary.BigEndian.PutUint64(length[:], uint64(len(path)))
			h.Write(length[:])
			h.Write([]byte(path))
		}
		h.Write([]byte(text))
		h.Sum(id[:0])
		if record, ok := t.cached(id).(*fieldRecord); ok {
			return record.result, b.Replay(record.cost)
		}
	}
	before := b.Used()
	result, err := engine.DetectField(ctx, text, b, detect.FieldContext{Endpoint: t.endpoint, Path: path})
	if err == nil && useCache {
		// Findings only refer to catalog-owned identifiers and offsets. Cloning
		// detaches their backing array from detector scratch and excess capacity.
		size := int64(216) + 96*int64(len(result.Findings)) + shadowedBytes(result.Lost)
		// An entry can outlive its catalog after SIGHUP.
		for _, f := range result.Findings {
			size += int64(len(f.RuleID))
		}
		if size > int64(t.cache.limits.MaxBytes) {
			return result, nil
		}
		record := &fieldRecord{cost: b.Used().Delta(before)}
		if t.retain(id, record, int(size)) {
			record.result = domain.ScanResult{Findings: slices.Clone(result.Findings), Lost: slices.Clone(result.Lost)}
		}
	}
	return result, err
}

// Subtract inherited aliases after source detection, before minting. Preserve
// both sides of a fresh sensitive capture that partially overlaps an alias.
func protectAliasSpans(text string, matcher *payload.AliasMatcher, found domain.ScanResult, b *domain.WorkBudget) (domain.ScanResult, error) {
	if err := b.ChargeScans(len(text), 1); err != nil {
		return domain.ScanResult{}, err
	}
	if err := b.ChargeVerification(len(text), 1); err != nil {
		return domain.ScanResult{}, err
	}
	remaining, err := b.RemainingTokens()
	if err != nil {
		return domain.ScanResult{}, err
	}
	opaque, err := matcher.Spans(text, "", remaining)
	if err != nil {
		return domain.ScanResult{}, b.Reject()
	}
	if len(opaque) == 0 {
		return found, nil
	}
	if err := b.ChargeTokens(len(opaque)); err != nil {
		return domain.ScanResult{}, err
	}
	var open []domain.Finding
	i := 0
	for _, f := range found.Findings {
		for i < len(opaque) && opaque[i].End <= f.Span.Start {
			i++
		}
		for j := i; j < len(opaque) && opaque[j].Start < f.Span.End; j++ {
			if f.Span.Start < opaque[j].Start {
				left := f
				left.Span.End = opaque[j].Start
				open = append(open, left)
			}
			f.Span.Start = max(f.Span.Start, opaque[j].End)
		}
		if f.Span.Start < f.Span.End {
			open = append(open, f)
		}
	}
	found.Findings = open
	return found, nil
}
