package detect

import (
	"llm-guard/internal/catalog"
	"llm-guard/internal/domain"
	"sort"
)

type candidate struct {
	group       *componentGroup
	finding     domain.Finding
	order       int
	specificity catalog.Specificity
}

// resolveCandidates unions connected overlaps. Adjacent spans stay separate.
func unionCandidates(candidates []candidate) []domain.Finding {
	ordered := make([]candidate, 0, len(candidates))
	for _, current := range candidates {
		if current.finding.Action == domain.Enforce {
			ordered = append(ordered, current)
		}
	}
	if len(ordered) == 0 {
		return []domain.Finding{}
	}
	sort.Slice(ordered, func(i, j int) bool {
		a, b := ordered[i], ordered[j]
		if a.finding.Span.Start != b.finding.Span.Start {
			return a.finding.Span.Start < b.finding.Span.Start
		}
		if a.finding.Span.End != b.finding.Span.End {
			return a.finding.Span.End < b.finding.Span.End
		}
		if a.order != b.order {
			return a.order < b.order
		}
		return a.finding.RuleID < b.finding.RuleID
	})

	resolved := make([]domain.Finding, 0, len(ordered))
	for start := 0; start < len(ordered); {
		first := ordered[start].finding
		representative := ordered[start]
		unionEnd := first.Span.End
		end := start + 1
		for end < len(ordered) && ordered[end].finding.Span.Start < unionEnd {
			current := ordered[end]
			unionEnd = max(unionEnd, current.finding.Span.End)
			if betterRepresentative(current, representative) {
				representative = current
			}
			end++
		}
		union := domain.Span{Start: first.Span.Start, End: unionEnd}
		// Keep legacy priority for overlaps. Explicit context selects the
		// role only when both candidates cover the resolved span exactly.
		if end-start > 1 && representative.finding.Span == union && representative.specificity != catalog.SpecificityExplicitContext {
			for _, current := range ordered[start:end] {
				if current.finding.Span == union && current.finding.Category == representative.finding.Category && current.specificity == catalog.SpecificityExplicitContext {
					representative = current
					break
				}
			}
		}
		finding := representative.finding
		finding.Span = union
		resolved = append(resolved, finding)
		start = end
	}
	return resolved
}

func betterRepresentative(current, selected candidate) bool {
	currentRank := categoryRank(current.finding.Category)
	selectedRank := categoryRank(selected.finding.Category)
	if currentRank != selectedRank {
		return currentRank < selectedRank
	}
	currentLength := current.finding.Span.End - current.finding.Span.Start
	selectedLength := selected.finding.Span.End - selected.finding.Span.Start
	if currentLength != selectedLength {
		return currentLength > selectedLength
	}
	if current.order != selected.order {
		return current.order < selected.order
	}
	return current.finding.RuleID < selected.finding.RuleID
}

func categoryRank(category domain.Category) int {
	switch category {
	case domain.CategorySecrets:
		return 0
	case domain.CategoryPII:
		return 1
	default:
		return 2
	}
}
