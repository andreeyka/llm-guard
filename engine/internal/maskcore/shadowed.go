package maskcore

import (
	"cmp"
	"slices"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// ShadowedLimit bounds the shadowed-rule pairs a turn keeps.
const ShadowedLimit = 64

// Keeping the first pairs in rule ID order gives the same bounded summary
// whether fields are merged individually or replayed as a cached fragment.
func mergeShadowed(dst *[]domain.Shadowed, incoming []domain.Shadowed) {
	for _, p := range incoming {
		pairs := *dst
		i, found := slices.BinarySearchFunc(pairs, p, func(a, b domain.Shadowed) int {
			return cmp.Or(cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.By, b.By))
		})
		if found {
			pairs[i].Count += p.Count
			continue
		}
		if i == ShadowedLimit {
			continue
		}
		if len(pairs) < ShadowedLimit {
			pairs = append(pairs, domain.Shadowed{})
		}
		copy(pairs[i+1:], pairs[i:])
		pairs[i] = p
		*dst = pairs
	}
}

func shadowedBytes(pairs []domain.Shadowed) int64 {
	n := int64(cap(pairs)) * 40
	for _, p := range pairs {
		n += int64(len(p.Rule) + len(p.By))
	}
	return n
}
