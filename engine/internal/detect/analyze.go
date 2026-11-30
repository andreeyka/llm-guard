package detect

import (
	"math"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

type byteSet [4]uint64

func (s *byteSet) add(b byte) {
	s[b>>6] |= uint64(1) << (b & 63)
}

func (s byteSet) has(b byte) bool {
	return s[b>>6]&(uint64(1)<<(b&63)) != 0
}

func (s byteSet) ascii() bool { return s[2] == 0 && s[3] == 0 }

func (s *byteSet) merge(other byteSet) {
	for i := range s {
		s[i] |= other[i]
	}
}

func (s byteSet) intersects(other byteSet) bool {
	for i := range s {
		if s[i]&other[i] != 0 {
			return true
		}
	}
	return false
}

var allBytes = byteSet{math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64}

type analysis struct {
	literals     []string
	literalDist  int // Upper bound on bytes before an anchor. -1 means unbounded.
	literalScore int // Runes in the shortest anchor literal.
	firstBytes   byteSet
	firstRun     int
	leftContext  bool
	beginText    bool
	minLen       int
	maxLen       int // -1 means unbounded.
}

// analyze uses the unexpanded syntax tree to keep repetition bounds intact.
func analyze(re *syntax.Regexp) analysis {
	first, run := firstPrefix(re)
	left, begin := leadingContext(re)
	anchor := requiredLiteral(re)
	slices.Sort(anchor.literals)
	return analysis{
		literals: slices.Compact(anchor.literals), literalDist: anchor.distance, literalScore: anchor.score,
		firstBytes: first, firstRun: run, leftContext: left, beginText: begin,
		minLen: minimumMatchWidth(re), maxLen: maxMatchWidth(re),
	}
}

func firstPrefix(re *syntax.Regexp) (byteSet, int) {
	switch re.Op {
	case syntax.OpLiteral:
		if len(re.Rune) != 0 {
			var set byteSet
			forRunes(re.Rune[0], re.Flags, func(r rune) { addRuneRange(&set, r, r) })
			return set, 1
		}
	case syntax.OpCharClass:
		var set byteSet
		for i := 0; i < len(re.Rune); i += 2 {
			addRuneRange(&set, re.Rune[i], re.Rune[i+1])
		}
		return set, 1
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return allBytes, 1
	case syntax.OpCapture:
		return firstPrefix(re.Sub[0])
	case syntax.OpRepeat, syntax.OpPlus, syntax.OpStar, syntax.OpQuest:
		sub := re.Sub[0]
		set, run := firstPrefix(sub)
		if re.Op == syntax.OpRepeat && re.Min > 1 && set.ascii() && singleRune(sub) {
			run = re.Min
		}
		return set, run
	case syntax.OpConcat:
		var set byteSet
		run := 0
		for _, sub := range re.Sub {
			next, count := firstPrefix(sub)
			set.merge(next)
			if count != 0 {
				if run == 0 {
					run = count
				} else {
					run = min(run, count)
				}
			}
			if minimumMatchWidth(sub) > 0 {
				break
			}
		}
		return set, run
	case syntax.OpAlternate:
		var set byteSet
		run := math.MaxInt
		for _, sub := range re.Sub {
			alt, count := firstPrefix(sub)
			set.merge(alt)
			if count != 0 {
				run = min(run, count)
			}
		}
		if run != math.MaxInt {
			return set, run
		}
	}
	return byteSet{}, 0
}

func singleRune(re *syntax.Regexp) bool {
	return re.Op == syntax.OpCharClass || re.Op == syntax.OpLiteral && len(re.Rune) == 1
}

func forRunes(initial rune, flags syntax.Flags, apply func(rune)) {
	apply(initial)
	if flags&syntax.FoldCase == 0 {
		return
	}
	for folded := unicode.SimpleFold(initial); folded != initial; folded = unicode.SimpleFold(folded) {
		apply(folded)
	}
}

func addRuneRange(set *byteSet, lo, hi rune) {
	for r := lo; r <= min(hi, utf8.RuneSelf-1); r++ {
		set.add(byte(r))
	}
	// Within each UTF-8 width the leading byte is monotone.
	for _, bounds := range [][2]rune{{0x80, 0x7ff}, {0x800, 0xffff}, {0x10000, utf8.MaxRune}} {
		a, b := max(lo, bounds[0]), min(hi, bounds[1])
		if a > b {
			continue
		}
		start, end := string(a)[0], string(b)[0]
		// Go may construct a class containing surrogate codepoints. Use the
		// width's entire byte range when a range endpoint is a surrogate.
		if !utf8.ValidRune(a) || !utf8.ValidRune(b) {
			start, end = string(bounds[0])[0], string(bounds[1])[0]
		}
		for lead := int(start); lead <= int(end); lead++ {
			set.add(byte(lead))
		}
	}
	if lo <= utf8.RuneError && hi >= utf8.RuneError {
		// Go also reads malformed input bytes as RuneError.
		set[2], set[3] = math.MaxUint64, math.MaxUint64
	}
}

func leadingContext(re *syntax.Regexp) (left, begin bool) {
	switch re.Op {
	case syntax.OpBeginText:
		return true, true
	case syntax.OpBeginLine, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return true, false
	}
	for _, sub := range re.Sub {
		a, b := leadingContext(sub)
		left, begin = left || a, begin || b
	}
	return left, begin
}

type literalAnchor struct {
	literals []string
	distance int
	score    int // Size of the shortest guaranteed alternative.
}

func requiredLiteral(re *syntax.Regexp) literalAnchor {
	none := literalAnchor{distance: -1}
	if set, ok := exactStrings(re); ok {
		if anchor := literalSet(set); anchor.score > 0 {
			return anchor
		}
	}
	switch re.Op {
	case syntax.OpLiteral:
		return literalRun(re)
	case syntax.OpCapture, syntax.OpPlus:
		return requiredLiteral(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return requiredLiteral(re.Sub[0])
		}
	case syntax.OpConcat:
		best, prefix := none, 0
		for i, sub := range re.Sub {
			candidate := requiredLiteral(sub)
			candidate.distance = addWidth(prefix, candidate.distance)
			if betterAnchor(candidate, best) {
				best = candidate
			}
			// Adjacent parts with few spellings join into longer literals.
			set := []string{""}
			for _, next := range re.Sub[i:] {
				spellings, ok := exactStrings(next)
				if ok {
					set, ok = literalProduct(set, spellings)
				}
				if !ok {
					break
				}
				joined := literalSet(set)
				joined.distance = prefix
				if betterAnchor(joined, best) {
					best = joined
				}
			}
			prefix = addWidth(prefix, maxMatchWidth(sub))
		}
		return best
	case syntax.OpAlternate:
		combined := literalAnchor{distance: 0, score: math.MaxInt}
		for _, sub := range re.Sub {
			option := requiredLiteral(sub)
			if len(option.literals) == 0 {
				return none
			}
			combined.literals = append(combined.literals, option.literals...)
			combined.score = min(combined.score, option.score)
			if combined.distance < 0 || option.distance < 0 {
				combined.distance = -1
			} else {
				combined.distance = max(combined.distance, option.distance)
			}
		}
		return combined
	}
	return none
}

// A bounded anchor wins over any unbounded one: only a bounded distance
// limits the search to windows, an unbounded literal merely shows presence.
func betterAnchor(a, b literalAnchor) bool {
	if a.score == 0 {
		return false
	}
	if b.score != 0 && (a.distance >= 0) != (b.distance >= 0) {
		return a.distance >= 0
	}
	if a.score != b.score {
		return a.score > b.score
	}
	return a.distance >= 0 && (b.distance < 0 || a.distance < b.distance)
}

// Literal sets stay small: every member becomes a prefilter pattern.
const (
	maxLiteralSet   = 64
	maxClassLiteral = 4
)

// exactStrings returns the folded spellings of an expression that matches
// few, finite strings. syntax.Parse factors common prefixes out of
// alternations, so time|tz arrives as t(?:ime|z); the spellings restore the
// whole words an anchor needs.
func exactStrings(re *syntax.Regexp) ([]string, bool) {
	switch re.Op {
	case syntax.OpEmptyMatch:
		return []string{""}, true
	case syntax.OpLiteral:
		if len(re.Rune) > 0 {
			return literalRun(re).literals, true
		}
		return []string{""}, true
	case syntax.OpCharClass:
		var set []string
		for i := 0; i < len(re.Rune); i += 2 {
			if re.Rune[i+1]-re.Rune[i] >= maxClassLiteral {
				return nil, false
			}
			for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
				set = literalUnion(set, []string{string(foldRune(r))})
			}
			if len(set) > maxClassLiteral {
				return nil, false
			}
		}
		return set, len(set) > 0
	case syntax.OpCapture:
		return exactStrings(re.Sub[0])
	case syntax.OpQuest:
		set, ok := exactStrings(re.Sub[0])
		return literalUnion(set, []string{""}), ok
	case syntax.OpRepeat:
		if re.Max < 0 || re.Max > maxClassLiteral {
			return nil, false
		}
		sub, ok := exactStrings(re.Sub[0])
		if !ok {
			return nil, false
		}
		var set []string
		power := []string{""}
		for n := 0; n <= re.Max; n++ {
			if n >= re.Min {
				if set = literalUnion(set, power); len(set) > maxLiteralSet {
					return nil, false
				}
			}
			if n < re.Max {
				if power, ok = literalProduct(power, sub); !ok {
					return nil, false
				}
			}
		}
		return set, true
	case syntax.OpConcat:
		set := []string{""}
		for _, sub := range re.Sub {
			spellings, ok := exactStrings(sub)
			if ok {
				set, ok = literalProduct(set, spellings)
			}
			if !ok {
				return nil, false
			}
		}
		return set, true
	case syntax.OpAlternate:
		var set []string
		for _, sub := range re.Sub {
			spellings, ok := exactStrings(sub)
			if !ok {
				return nil, false
			}
			if set = literalUnion(set, spellings); len(set) > maxLiteralSet {
				return nil, false
			}
		}
		return set, true
	}
	return nil, false
}

func literalUnion(set, more []string) []string {
	for _, s := range more {
		if !slices.Contains(set, s) {
			set = append(set, s)
		}
	}
	return set
}

func literalProduct(prefixes, suffixes []string) ([]string, bool) {
	if len(prefixes)*len(suffixes) > maxLiteralSet {
		return nil, false
	}
	product := make([]string, 0, len(prefixes)*len(suffixes))
	for _, prefix := range prefixes {
		for _, suffix := range suffixes {
			product = literalUnion(product, []string{prefix + suffix})
		}
	}
	return product, true
}

// literalSet anchors on a set of spellings. Its score is the shortest one
// in runes, and zero when the set holds the empty string.
func literalSet(set []string) literalAnchor {
	anchor := literalAnchor{literals: set, score: math.MaxInt}
	for _, s := range set {
		anchor.score = min(anchor.score, utf8.RuneCountInString(s))
	}
	if anchor.score == 0 || len(set) == 0 {
		return literalAnchor{distance: -1}
	}
	return anchor
}

func literalRun(re *syntax.Regexp) literalAnchor {
	if len(re.Rune) == 0 {
		return literalAnchor{distance: -1}
	}
	var text strings.Builder
	for _, r := range re.Rune {
		text.WriteRune(foldRune(r))
	}
	return literalAnchor{literals: []string{text.String()}, score: len(re.Rune)}
}

func addWidth(x, y int) int {
	if x < 0 || y < 0 || x > math.MaxInt-y {
		return -1
	}
	return x + y
}

func maxMatchWidth(re *syntax.Regexp) int {
	switch re.Op {
	case syntax.OpLiteral:
		width := 0
		for _, r := range re.Rune {
			longest := 1
			forRunes(r, re.Flags, func(folded rune) { longest = max(longest, utf8.RuneLen(folded)) })
			width = addWidth(width, longest)
		}
		return width
	case syntax.OpCharClass:
		if len(re.Rune) == 0 {
			return 0
		}
		width := utf8.RuneLen(re.Rune[len(re.Rune)-1])
		if width < 0 {
			// A surrogate endpoint can terminate a range of valid runes.
			return utf8.UTFMax
		}
		return width
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return utf8.UTFMax
	case syntax.OpCapture, syntax.OpQuest:
		return maxMatchWidth(re.Sub[0])
	case syntax.OpPlus, syntax.OpStar:
		if maxMatchWidth(re.Sub[0]) == 0 {
			return 0
		}
		return -1
	case syntax.OpRepeat:
		width := maxMatchWidth(re.Sub[0])
		if re.Max == 0 || width == 0 {
			return 0
		}
		if re.Max < 0 || width < 0 || re.Max > math.MaxInt/width {
			return -1
		}
		return re.Max * width
	case syntax.OpConcat:
		width := 0
		for _, sub := range re.Sub {
			width = addWidth(width, maxMatchWidth(sub))
		}
		return width
	case syntax.OpAlternate:
		width := 0
		for _, sub := range re.Sub {
			alt := maxMatchWidth(sub)
			if alt < 0 {
				return -1
			}
			width = max(width, alt)
		}
		return width
	default:
		return 0
	}
}
