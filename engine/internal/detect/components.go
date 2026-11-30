package detect

import (
	"cmp"
	"slices"
	"sort"

	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// A group comes from a successful complete parse of its original range. It
// owns its syntax and the components it hides. A component it leaves public
// is open to other rules together with its label, such as the key of a query
// parameter, and adjacent open components form one open region: a value that
// spans lat=..&lon=.. stays one value.
type componentGroup struct {
	span  domain.Span
	order int
	open  []domain.Span
}

// leaveOpen opens a range, joining it to an open range one separator before.
func (g *componentGroup) leaveOpen(span domain.Span) {
	if n := len(g.open); n > 0 {
		if last := &g.open[n-1]; last.Start <= span.Start && span.Start <= last.End+1 {
			last.End = max(last.End, span.End)
			return
		}
	}
	g.open = append(g.open, span)
}

func (g *componentGroup) admits(span domain.Span) bool {
	return slices.ContainsFunc(g.open, func(o domain.Span) bool { return o.Start <= span.Start && span.End <= o.End })
}

// cutBy reports whether an explicitly typed value crosses or contains the
// structure. Then the parse cut a piece out of another value, as host:port
// does with geo:55,37, and the whole structure yields.
func (g *componentGroup) cutBy(c candidate) bool {
	span := c.finding.Span
	return c.group != g && c.specificity == catalog.SpecificityExplicitContext && c.finding.Action == domain.Enforce &&
		g.span.Start < span.End && span.Start < g.span.End && (span.Start < g.span.Start || g.span.End < span.End)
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
	yielded := map[*componentGroup]bool{}
	for _, c := range all {
		for _, g := range groups {
			if g.cutBy(c) {
				yielded[g] = true
			}
		}
	}
	groups = slices.DeleteFunc(groups, func(g *componentGroup) bool { return yielded[g] })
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
		if c.finding.Action != domain.Enforce || yielded[c.group] {
			continue
		}
		span := c.finding.Span
		i := sort.Search(len(selected), func(i int) bool { return selected[i].span.End > span.Start })
		cursor := span.Start
		for ; i < len(selected) && selected[i].span.Start < span.End; i++ {
			g := selected[i]
			if c.group == g || g.admits(span) {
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
