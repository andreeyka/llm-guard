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
	span domain.Span
	rank ruleRank
	rule domain.RuleID
	open []domain.Span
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

// competes orders component groups: the higher tier and priority, then the
// earlier start, the longer span and the smaller rule ID.
func competes(a, b *componentGroup) int {
	if n := cmp.Compare(b.rank.tier, a.rank.tier); n != 0 {
		return n
	}
	if n := cmp.Compare(b.rank.priority, a.rank.priority); n != 0 {
		return n
	}
	if n := cmp.Compare(a.span.Start, b.span.Start); n != 0 {
		return n
	}
	if n := cmp.Compare(b.span.End, a.span.End); n != 0 {
		return n
	}
	return cmp.Compare(a.rule, b.rule)
}

func resolveCandidates(all []candidate, budget *domain.WorkBudget, trackLost bool) (domain.ScanResult, error) {
	var lost *lostTally
	if trackLost {
		lost = &lostTally{}
	}
	seen := map[*componentGroup]bool{}
	var groups []*componentGroup
	for _, c := range all {
		if c.group != nil && !seen[c.group] {
			seen[c.group] = true
			groups = append(groups, c.group)
		}
	}
	if len(groups) == 0 {
		findings := unionCandidates(all, lost)
		return domain.ScanResult{Findings: findings, Lost: lost.result()}, nil
	}
	// A group cut by an explicitly typed value yields to the value.
	yielded := map[*componentGroup]domain.RuleID{}
	for _, c := range all {
		for _, g := range groups {
			if _, done := yielded[g]; !done && g.cutBy(c) {
				yielded[g] = c.finding.RuleID
			}
		}
	}
	groups = slices.DeleteFunc(groups, func(g *componentGroup) bool { _, ok := yielded[g]; return ok })
	slices.SortFunc(groups, competes)
	// Take the groups from the highest-ranked down; a group overlapping one
	// already taken loses its structure.
	var selected []*componentGroup
	for _, g := range groups {
		at := sort.Search(len(selected), func(i int) bool { return selected[i].span.End > g.span.Start })
		if at == len(selected) || selected[at].span.Start >= g.span.End {
			selected = slices.Insert(selected, at, g)
		}
	}
	var out []candidate
	// swallowed are candidates a structure removed whole, with its rule.
	type swallow struct {
		finding domain.Finding
		by      domain.RuleID
	}
	var swallowed []swallow
	for _, c := range all {
		if c.finding.Action != domain.Enforce {
			continue
		}
		if by, ok := yielded[c.group]; ok {
			lost.add(c.finding.RuleID, by)
			continue
		}
		span := c.finding.Span
		i := sort.Search(len(selected), func(i int) bool { return selected[i].span.End > span.Start })
		cursor, emitted := span.Start, false
		var by domain.RuleID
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
				out, emitted = append(out, left), true
			}
			cursor = max(cursor, g.span.End)
			by = g.rule
		}
		if cursor < span.End {
			c.finding.Span.Start = cursor
			out = append(out, c)
		} else if !emitted && lost != nil {
			swallowed = append(swallowed, swallow{c.finding, by})
		}
	}
	findings := unionCandidates(out, lost)
	// A swallowed candidate is lost to the final finding covering it, or
	// else to the structure that removed it.
	for _, s := range swallowed {
		by := s.by
		j := sort.Search(len(findings), func(j int) bool { return findings[j].Span.End > s.finding.Span.Start })
		if j < len(findings) && findings[j].Span.Start <= s.finding.Span.Start && s.finding.Span.End <= findings[j].Span.End {
			by = findings[j].RuleID
		}
		if by != "" {
			lost.add(s.finding.RuleID, by)
		}
	}
	return domain.ScanResult{Findings: findings, Lost: lost.result()}, nil
}
