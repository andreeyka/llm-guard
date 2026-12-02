package detect

import (
	"slices"
	"sort"

	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// ruleRank is the precedence a rule declares for overlaps (Rule.Tier,
// Priority and Merge). It never depends on the order of the catalog.
type ruleRank struct {
	tier      int
	priority  int
	mergeNone bool
}

func rankOf(rule catalog.Rule) ruleRank {
	return ruleRank{tier: rule.EffectiveTier().Rank(), priority: rule.Priority, mergeNone: rule.Merge == catalog.MergeNone}
}

type candidate struct {
	group       *componentGroup
	finding     domain.Finding
	rank        ruleRank
	specificity catalog.Specificity
}

// outranks orders candidates for overlap resolution, a strict total order:
// the higher tier, then the higher priority, then secrets before PII, the
// longer span and the smaller rule ID. Explicit context, which only decides
// between identical spans, is applied by takesOver.
func outranks(a, b candidate) bool {
	if a.rank.tier != b.rank.tier {
		return a.rank.tier > b.rank.tier
	}
	if a.rank.priority != b.rank.priority {
		return a.rank.priority > b.rank.priority
	}
	if ca, cb := categoryRank(a.finding.Category), categoryRank(b.finding.Category); ca != cb {
		return ca < cb
	}
	if la, lb := a.finding.Span.End-a.finding.Span.Start, b.finding.Span.End-b.finding.Span.Start; la != lb {
		return la > lb
	}
	if a.finding.RuleID != b.finding.RuleID {
		return a.finding.RuleID < b.finding.RuleID
	}
	if a.finding.Span.Start != b.finding.Span.Start {
		return a.finding.Span.Start < b.finding.Span.Start
	}
	return a.finding.Type < b.finding.Type
}

// takesOver reports whether c, ranked below s, still names their span: on
// identical coverage within one tier and priority, explicit context wins.
func takesOver(c, s candidate) bool {
	return c.finding.Span == s.finding.Span && c.rank.tier == s.rank.tier && c.rank.priority == s.rank.priority &&
		c.specificity == catalog.SpecificityExplicitContext && s.specificity != catalog.SpecificityExplicitContext
}

// mergeable reports whether overlapping candidates join into one span: both
// allow it and they agree on tier, category and entity type.
func mergeable(a, b candidate) bool {
	return !a.rank.mergeNone && !b.rank.mergeNone && a.rank.tier == b.rank.tier &&
		a.finding.Category == b.finding.Category && a.finding.Type == b.finding.Type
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

// lostTally counts candidates that lost an overlap, per pair of rules, in
// the order they were first lost.
type lostTally struct {
	lost  []domain.Shadowed
	index map[[2]domain.RuleID]int
}

func (t *lostTally) add(rule, by domain.RuleID) {
	if t == nil || rule == by {
		return
	}
	pair := [2]domain.RuleID{rule, by}
	if k, ok := t.index[pair]; ok {
		t.lost[k].Count++
		return
	}
	if t.index == nil {
		t.index = map[[2]domain.RuleID]int{}
	}
	t.index[pair] = len(t.lost)
	t.lost = append(t.lost, domain.Shadowed{Rule: rule, By: by, Count: 1})
}

func (t *lostTally) result() []domain.Shadowed {
	if t == nil {
		return nil
	}
	return t.lost
}

// resolved is one final span and the candidate that names it.
type resolved struct {
	span domain.Span
	rep  candidate
}

// unionCandidates resolves overlapping enforced candidates. Taken from the
// highest-ranked down, a candidate that overlaps nothing selected is
// selected. One that overlaps only selected spans it may merge with joins
// them into their union, named by the highest-ranked candidate. Any other
// overlapping candidate is dropped whole and counted as lost to the
// highest-ranked span it overlaps. Adjacent spans stay separate.
func unionCandidates(candidates []candidate, lost *lostTally) []domain.Finding {
	ordered := make([]candidate, 0, len(candidates))
	for _, c := range candidates {
		if c.finding.Action == domain.Enforce {
			ordered = append(ordered, c)
		}
	}
	if len(ordered) == 0 {
		return []domain.Finding{}
	}
	slices.SortStableFunc(ordered, func(a, b candidate) int {
		switch {
		case outranks(a, b):
			return -1
		case outranks(b, a):
			return 1
		}
		return 0
	})
	// selected stays sorted by span start; its spans are disjoint.
	var selected []resolved
	for _, c := range ordered {
		span := c.finding.Span
		first := sort.Search(len(selected), func(i int) bool { return selected[i].span.End > span.Start })
		last := first
		compatible := true
		var winner *resolved
		for ; last < len(selected) && selected[last].span.Start < span.End; last++ {
			s := &selected[last]
			if !mergeable(s.rep, c) {
				compatible = false
				if winner == nil || outranks(s.rep, winner.rep) {
					winner = s
				}
			}
		}
		switch {
		case first == last:
			selected = slices.Insert(selected, first, resolved{span: span, rep: c})
		case last == first+1 && selected[first].span == span && takesOver(c, selected[first].rep):
			lost.add(selected[first].rep.finding.RuleID, c.finding.RuleID)
			selected[first].rep = c
		case !compatible:
			lost.add(c.finding.RuleID, winner.rep.finding.RuleID)
		default:
			joined := resolved{span: span, rep: selected[first].rep}
			for _, s := range selected[first:last] {
				if outranks(s.rep, joined.rep) {
					joined.rep = s.rep
				}
				joined.span.Start = min(joined.span.Start, s.span.Start)
				joined.span.End = max(joined.span.End, s.span.End)
			}
			for _, s := range selected[first:last] {
				lost.add(s.rep.finding.RuleID, joined.rep.finding.RuleID)
			}
			lost.add(c.finding.RuleID, joined.rep.finding.RuleID)
			selected = slices.Replace(selected, first, last, joined)
		}
	}
	out := make([]domain.Finding, len(selected))
	for i, s := range selected {
		out[i] = s.rep.finding
		out[i].Span = s.span
	}
	return out
}
