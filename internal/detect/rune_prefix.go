package detect

import (
	"math"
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
	return newRunePrefix(firstRuneRanges(expr))
}

// A run filter pays off only when ordinary text keeps leaving the alphabet.
const minAlphabetGaps = 24

// compileAlphabet returns every rune a match can contain. It returns nil when
// the expression looks at its context, since a run hides the neighbouring
// text, or when it accepts nearly all printable ASCII.
func compileAlphabet(expr *syntax.Regexp) *runePrefix {
	ranges, ok := alphabetRanges(expr, nil)
	if !ok {
		return nil
	}
	alphabet := newRunePrefix(ranges)
	gaps := 0
	for b := ' '; b <= '~'; b++ {
		if !alphabet.common[b] {
			gaps++
		}
	}
	if gaps < minAlphabetGaps {
		return nil
	}
	return &alphabet
}

func alphabetRanges(re *syntax.Regexp, result []runeRange) ([]runeRange, bool) {
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			forRunes(r, re.Flags, func(r rune) { result = append(result, runeRange{r, r}) })
		}
	case syntax.OpCharClass:
		for i := 0; i < len(re.Rune); i += 2 {
			result = append(result, runeRange{re.Rune[i], re.Rune[i+1]})
		}
	case syntax.OpEmptyMatch, syntax.OpCapture, syntax.OpPlus, syntax.OpStar, syntax.OpRepeat, syntax.OpQuest, syntax.OpConcat, syntax.OpAlternate:
	default:
		// Any character, line and text anchors, word boundaries.
		return nil, false
	}
	ok := true
	for _, sub := range re.Sub {
		if result, ok = alphabetRanges(sub, result); !ok {
			return nil, false
		}
	}
	return result, true
}

// minDigitGroups returns a lower bound on the number of separate runs of
// ASCII digits in any match, and whether a match can start or end with a
// digit. Two coordinates need two numbers, so text with one is skipped.
func minDigitGroups(re *syntax.Regexp) (groups int, first, last bool) {
	switch re.Op {
	case syntax.OpLiteral:
		for i, r := range re.Rune {
			if asciiDigit(r) && (i == 0 || !asciiDigit(re.Rune[i-1])) {
				groups++
			}
		}
		return groups, len(re.Rune) > 0 && asciiDigit(re.Rune[0]), len(re.Rune) > 0 && asciiDigit(re.Rune[len(re.Rune)-1])
	case syntax.OpCharClass:
		only, some := len(re.Rune) > 0, false
		for i := 0; i < len(re.Rune); i += 2 {
			only = only && re.Rune[i] >= '0' && re.Rune[i+1] <= '9'
			some = some || re.Rune[i] <= '9' && re.Rune[i+1] >= '0'
		}
		if only {
			return 1, true, true
		}
		return 0, some, some
	case syntax.OpCapture, syntax.OpPlus:
		return minDigitGroups(re.Sub[0])
	case syntax.OpStar, syntax.OpQuest, syntax.OpRepeat:
		groups, first, last = minDigitGroups(re.Sub[0])
		if re.Op != syntax.OpRepeat || re.Min == 0 {
			groups = 0
		}
		return groups, first, last
	case syntax.OpAlternate:
		groups = math.MaxInt
		for _, sub := range re.Sub {
			g, f, l := minDigitGroups(sub)
			groups, first, last = min(groups, g), first || f, last || l
		}
		return groups, first, last
	case syntax.OpConcat:
		// started stays false until a part must consume input: only then is
		// the start of the whole fixed. Adjacent numbers may merge into one.
		started := false
		for _, sub := range re.Sub {
			g, f, l := minDigitGroups(sub)
			merged := groups + g
			if groups > 0 && g > 0 && last && f {
				merged--
			}
			groups = max(groups, g, merged)
			if !started {
				first = first || f
			}
			if minimumMatchWidth(sub) > 0 {
				started, last = true, l
			} else {
				last = last || l
			}
		}
		return groups, first, last
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return 0, true, true
	}
	return 0, false, false
}

func newRunePrefix(ranges []runeRange) runePrefix {
	var prefix runePrefix
	for _, rr := range ranges {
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
