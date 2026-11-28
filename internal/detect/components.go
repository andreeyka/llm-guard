package detect

import (
	"cmp"
	"slices"
	"sort"

	"llm-guard/internal/domain"
)

// A group comes from a successful complete parse of its original range.
// Independent findings are still meaningful inside open data fields.
type componentGroup struct {
	span  domain.Span
	order int
	open  []domain.Span
}

func resolveCandidates(all []candidate, budget *domain.WorkBudget, trackLost bool) (domain.ScanResult, error) {
	seen := map[*componentGroup]bool{}
	var groups []*componentGroup
	for _, c := range all {
		if c.group != nil && !seen[c.group] {
			seen[c.group] = true
			groups = append(groups, c.group)
		}
	}
	if len(groups) == 0 {
		result := domain.ScanResult{Findings: unionCandidates(all)}
		if trackLost && len(result.Findings) < len(all) {
			result.Lost = shadowedCandidates(all, result.Findings)
		}
		return result, nil
	}
	slices.SortFunc(groups, func(a, b *componentGroup) int {
		if n := cmp.Compare(a.span.Start, b.span.Start); n != 0 {
			return n
		}
		if n := cmp.Compare(b.span.End, a.span.End); n != 0 {
			return n
		}
		return cmp.Compare(a.order, b.order)
	})
	selected := groups[:0]
	for _, g := range groups {
		if len(selected) == 0 || selected[len(selected)-1].span.End <= g.span.Start {
			selected = append(selected, g)
		}
	}
	var out []candidate
	for _, c := range all {
		if c.finding.Action != domain.Enforce {
			continue
		}
		span := c.finding.Span
		i := sort.Search(len(selected), func(i int) bool { return selected[i].span.End > span.Start })
		cursor := span.Start
		for ; i < len(selected) && selected[i].span.Start < span.End; i++ {
			g := selected[i]
			if c.group == g || slices.ContainsFunc(g.open, func(o domain.Span) bool { return o.Start <= span.Start && span.End <= o.End }) {
				continue
			}
			if err := budget.ChargeCandidates(1); err != nil {
				return domain.ScanResult{}, err
			}
			if cursor < g.span.Start {
				left := c
				left.finding.Span = domain.Span{Start: cursor, End: g.span.Start}
				out = append(out, left)
			}
			cursor = max(cursor, g.span.End)
		}
		if cursor < span.End {
			c.finding.Span.Start = cursor
			out = append(out, c)
		}
	}
	result := domain.ScanResult{Findings: unionCandidates(out)}
	if trackLost {
		// Compare the original candidates: clipping can leave only part of a match.
		result.Lost = shadowedCandidates(all, result.Findings)
	}
	return result, nil
}
