package guard

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"strconv"
	"strings"

	"llm-guard/internal/alias"
	"llm-guard/internal/detect"
	"llm-guard/internal/domain"
	"llm-guard/internal/protocol"
	"llm-guard/internal/state"
)

func numericOrder(a, b string) int {
	x, _ := strconv.ParseFloat(a, 64)
	y, _ := strconv.ParseFloat(b, 64)
	if x < y {
		return -1
	}
	if x > y {
		return 1
	}
	return 0
}

// Render both corners together. Keep east/west order (including a dateline
// crossing), south/north order, and degenerate extents. Height is passed through.
func (t *Turn) boxCandidate(values []string, attempt int) ([]string, bool) {
	dim := len(values) / 2
	masked := slices.Clone(values)
	for _, start := range []int{0, dim} {
		pair, _ := domain.NewSecretText(values[start+1] + ", " + values[start])
		c, ok := alias.Generate(t.Key, t.Snapshot.ChainID, domain.Value{Type: domain.EntityTypeCoordinates, Category: domain.CategoryPII, Original: pair}, "", "", attempt)
		lat, lon, split := strings.Cut(c.Display, ",")
		if !ok || !split {
			return nil, false
		}
		masked[start], masked[start+1] = strings.TrimSpace(lon), strings.TrimSpace(lat)
	}
	for axis := 0; axis < 2; axis++ {
		order := numericOrder(values[axis], values[dim+axis])
		if order == 0 {
			masked[dim+axis] = masked[axis]
		}
		if numericOrder(masked[axis], masked[dim+axis]) != order {
			return nil, false
		}
	}
	return masked, true
}

func (t *Turn) maskBoundingBox(ctx context.Context, policy *detect.StructuredPolicy, observe bool, budget *domain.WorkBudget, hits *[]domain.Occurrence) protocol.BoundingBox {
	return func(path string, values []string) ([]string, error) {
		allowed, err := policy.AllowsBox(t.endpoint, path, values, budget)
		if err != nil || !allowed {
			return nil, err
		}
		if _, already := t.Snapshot.Pairs.Lookup(protocol.BBoxKey(values)); already {
			return nil, nil
		}
		if err := budget.ChargeCandidates(1); err != nil {
			return nil, err
		}
		if err := budget.ChargeOccurrences(4); err != nil {
			return nil, err
		}
		record := func(masked []string, key domain.Placeholder) {
			for i, raw := range values {
				if i%(len(values)/2) != 2 {
					*hits = append(*hits, coordinateHit(path+"/"+strconv.Itoa(i), raw, masked[i], key))
				}
			}
		}
		if observe {
			record(values, "")
			return values, nil
		}
		if t.Snapshot.ChainID == "" {
			t.Snapshot.ChainID = rand.Text()
		}
		source, _ := domain.NewSecretText(strings.Join(values, ","))
		for attempt := 0; attempt < alias.Attempts; attempt++ {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			masked, ok := t.boxCandidate(values, attempt)
			if !ok {
				continue
			}
			key := protocol.BBoxKey(masked)
			if _, present := t.Snapshot.Pairs.Lookup(key); !present && t.literals.contains(map[string]string{string(key): ""}) {
				continue
			}
			if err := t.Snapshot.Pairs.Remember(key, source); err != nil {
				if errors.Is(err, state.ErrCollision) {
					continue
				}
				return nil, err
			}
			record(masked, key)
			return masked, nil
		}
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
}
