package detect

import (
	"regexp/syntax"
	"slices"
	"sort"
	"unicode/utf8"
)

type runeRange struct {
	lo, hi rune
}

type runePrefix struct {
	common [commonRuneLimit]bool
	other  []runeRange
}

func compileRunePrefix(expr *syntax.Regexp) runePrefix {
	var prefix runePrefix
	for _, rr := range firstRuneRanges(expr) {
		for r := rr.lo; r <= min(rr.hi, commonRuneLimit-1); r++ {
			prefix.common[r] = true
		}
		if rr.hi >= commonRuneLimit {
			prefix.other = append(prefix.other, runeRange{max(rr.lo, commonRuneLimit), rr.hi})
		}
	}
	slices.SortFunc(prefix.other, func(a, b runeRange) int { return int(a.lo - b.lo) })
	merged := prefix.other[:0]
	for _, rr := range prefix.other {
		if len(merged) > 0 && rr.lo <= merged[len(merged)-1].hi+1 {
			merged[len(merged)-1].hi = max(merged[len(merged)-1].hi, rr.hi)
		} else {
			merged = append(merged, rr)
		}
	}
	prefix.other = merged
	return prefix
}

func (p *runePrefix) has(r rune) bool {
	if r < commonRuneLimit {
		return p.common[r]
	}
	at := sort.Search(len(p.other), func(i int) bool { return p.other[i].hi >= r })
	return at < len(p.other) && p.other[at].lo <= r
}

func firstRuneRanges(re *syntax.Regexp) []runeRange {
	switch re.Op {
	case syntax.OpLiteral:
		var result []runeRange
		if len(re.Rune) != 0 {
			forRunes(re.Rune[0], re.Flags, func(r rune) { result = append(result, runeRange{r, r}) })
		}
		return result
	case syntax.OpCharClass:
		result := make([]runeRange, 0, len(re.Rune)/2)
		for i := 0; i < len(re.Rune); i += 2 {
			result = append(result, runeRange{re.Rune[i], re.Rune[i+1]})
		}
		return result
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return []runeRange{{0, utf8.MaxRune}}
	case syntax.OpCapture, syntax.OpPlus, syntax.OpStar, syntax.OpRepeat, syntax.OpQuest:
		return firstRuneRanges(re.Sub[0])
	case syntax.OpConcat, syntax.OpAlternate:
		var result []runeRange
		for _, sub := range re.Sub {
			result = append(result, firstRuneRanges(sub)...)
			if re.Op == syntax.OpConcat && minimumMatchWidth(sub) > 0 {
				break
			}
		}
		return result
	default:
		return nil
	}
}
