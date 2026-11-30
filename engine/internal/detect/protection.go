package detect

import (
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/placeholder"
	"sort"
)

func firstProtected(tokens []placeholder.Token, start domain.ByteOffset) int {
	return sort.Search(len(tokens), func(i int) bool { return tokens[i].Span.End > start })
}

// appendUnprotected subtracts sorted opaque intervals only AFTER the original
// finding passes every source gate. It never rescans or widens a capture. Lookup
// costs O(log(tokens)+overlaps), independent of disjoint preceding tokens.
func appendUnprotected(out []candidate, current candidate, tokens []placeholder.Token, budget *domain.WorkBudget) ([]candidate, error) {
	start, end := current.finding.Span.Start, current.finding.Span.End
	first := firstProtected(tokens, start)
	emit := func(left, right domain.ByteOffset) error {
		if left >= right {
			return nil
		}
		if err := budget.ChargeCandidates(1); err != nil {
			return err
		}
		fragment := current
		fragment.finding.Span = domain.Span{Start: left, End: right}
		out = append(out, fragment)
		return nil
	}
	for i := first; i < len(tokens) && tokens[i].Span.Start < end; i++ {
		token := tokens[i].Span
		if err := emit(start, min(end, token.Start)); err != nil {
			return nil, err
		}
		start = max(start, token.End)
		if start >= end {
			return out, nil
		}
	}
	if err := emit(start, end); err != nil {
		return nil, err
	}
	return out, nil
}
