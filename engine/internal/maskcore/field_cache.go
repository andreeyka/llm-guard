package maskcore

import (
	"context"
	"encoding/binary"
	"slices"

	"github.com/andreeyka/llm-guard/engine/internal/detect"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/protocol"
)

type fieldRecord struct {
	result domain.ScanResult
	cost   domain.WorkLimits
}

// detect runs the engine over one field, through the turn's cache when it has
// one. The key, structure and immutability select rules, so they are part of the
// cache key; the path is too when a rule has a scope. Findings do not depend
// on the mode, but they do on the engine: the observer keeps its own records.
func (t *Turn) detect(ctx context.Context, engine *detect.Engine, f protocol.Field, b *domain.WorkBudget) (domain.ScanResult, error) {
	var id [32]byte
	useCache := t.Cache != nil
	if useCache {
		scoped := engine.HasScope()
		kind := "text"
		if f.Immutable {
			kind = "immutable"
		}
		selectors := []string{f.Key, string(f.Structure), kind}
		if scoped {
			selectors = append(selectors, f.Path)
		}
		size := len(f.Text)
		for _, part := range selectors {
			size += 8 + len(part)
		}
		if err := b.ChargeFieldHash(size); err != nil {
			return domain.ScanResult{}, err
		}
		batch := t.batch()
		if batch.fieldHasher == nil {
			selector := "field"
			if scoped {
				selector = "scoped-field:" + t.Endpoint
			}
			if engine.Observing() {
				selector = "observe-" + selector
			}
			batch.fieldHasher = t.Cache.hasher(t.Key, t.Revision, t.cacheFormat, selector)
		}
		h := batch.fieldHasher
		h.Reset()
		// JSON keys and field values can contain arbitrary delimiters.
		for _, part := range selectors {
			var length [8]byte
			binary.BigEndian.PutUint64(length[:], uint64(len(part)))
			h.Write(length[:])
			h.Write([]byte(part))
		}
		h.Write([]byte(f.Text))
		h.Sum(id[:0])
		if record, ok := t.cached(id).(*fieldRecord); ok {
			return record.result, b.Replay(record.cost)
		}
	}
	before := b.Used()
	result, err := engine.DetectField(ctx, f.Text, b, t.fieldContext(f))
	if err == nil && useCache {
		// Findings only refer to catalog-owned identifiers and offsets. Cloning
		// detaches their backing array from detector scratch and excess capacity.
		size := int64(216) + 96*int64(len(result.Findings)) + shadowedBytes(result.Lost)
		// An entry can outlive its catalog after SIGHUP.
		for _, f := range result.Findings {
			size += int64(len(f.RuleID))
		}
		if size > int64(t.Cache.limits.MaxBytes) {
			return result, nil
		}
		record := &fieldRecord{cost: b.Used().Delta(before)}
		if t.retain(id, record, int(size)) {
			record.result = domain.ScanResult{Findings: slices.Clone(result.Findings), Lost: slices.Clone(result.Lost)}
		}
	}
	return result, err
}
