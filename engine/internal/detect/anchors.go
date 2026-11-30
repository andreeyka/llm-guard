package detect

import (
	"math"
	"regexp"
	"regexp/syntax"
	"slices"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// Each side of a witness is bounded by both an alphabet and a maximum
// byte width. A negative width is allowed only with a runtime guard.
type anchorSide struct {
	alphabet, first, last byteSet
	width, minimum        int
	// expr bounds an unbounded side by its expression (anchor_sides.go).
	expr *sideExpr
}
type anchorWitness struct {
	key              string
	class, threshold int
	left, right      anchorSide
	nodes            sideNodes
}
type anchorPlan struct {
	id      int
	pattern *regexp.Regexp
}
type anchorDispatch struct {
	plan int
	w    anchorWitness
}
type anchorHits struct {
	windows  []searchWindow
	expanded int
	fallback bool
}

func anchorAlpha(n *syntax.Regexp) byteSet {
	var a byteSet
	switch n.Op {
	case syntax.OpLiteral:
		for _, r := range n.Rune {
			forRunes(r, n.Flags, func(f rune) { addRuneRange(&a, f, f) })
		}
	case syntax.OpCharClass:
		for i := 0; i < len(n.Rune); i += 2 {
			addRuneRange(&a, n.Rune[i], n.Rune[i+1])
		}
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return allBytes
	}
	for _, ch := range n.Sub {
		a.merge(anchorAlpha(ch))
	}
	if !a.ascii() {
		a[2], a[3] = ^uint64(0), ^uint64(0)
	}
	return a
}

func edgeSet(n *syntax.Regexp, left bool) byteSet {
	var a byteSet
	switch n.Op {
	case syntax.OpLiteral:
		if len(n.Rune) > 0 {
			i := 0
			if !left {
				i = len(n.Rune) - 1
			}
			forRunes(n.Rune[i], n.Flags, func(f rune) { addRuneRange(&a, f, f) })
		}
	case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		a = anchorAlpha(n)
	case syntax.OpConcat, syntax.OpAlternate:
		for j := range n.Sub {
			i := j
			if !left {
				i = len(n.Sub) - j - 1
			}
			ch := n.Sub[i]
			a.merge(edgeSet(ch, left))
			if n.Op == syntax.OpConcat && minimumMatchWidth(ch) > 0 {
				break
			}
		}
	case syntax.OpPlus, syntax.OpRepeat, syntax.OpCapture, syntax.OpQuest, syntax.OpStar:
		a = edgeSet(n.Sub[0], left)
	}
	if !a.ascii() {
		a[2], a[3] = ^uint64(0), ^uint64(0)
	}
	return a
}

func surroundingBytes(n *syntax.Regexp) anchorSide {
	return anchorSide{alphabet: anchorAlpha(n), first: edgeSet(n, true), last: edgeSet(n, false), width: maxMatchWidth(n), minimum: minimumMatchWidth(n)}
}

func (s anchorSide) plus(o anchorSide) anchorSide {
	s.alphabet.merge(o.alphabet)
	s.width = addWidth(s.width, o.width)
	if s.minimum == 0 {
		s.first.merge(o.first)
	}
	if o.minimum == 0 {
		o.last.merge(s.last)
	}
	s.last = o.last
	s.minimum = min(minimumWidthCeiling, s.minimum+o.minimum)
	return s
}

func classOK(n *syntax.Regexp, idx int) bool {
	if n.Op != syntax.OpCharClass {
		return false
	}
	a := anchorAlpha(n)
	if !a.ascii() {
		return false
	}
	for i := 0; i < 128; i++ {
		if a.has(byte(i)) && !isAnchorToken(byte(i), idx) {
			return false
		}
	}
	return true
}

// requiredWitnesses returns alternatives covering every possible match.
// Each chosen anchor carries conservative byte bounds on the surrounding regex.
func requiredWitnesses(n *syntax.Regexp) ([]anchorWitness, int) {
	switch n.Op {
	case syntax.OpCapture:
		return requiredWitnesses(n.Sub[0])
	case syntax.OpLiteral:
		a := literalRun(n)
		if len(a.literals) > 0 {
			return []anchorWitness{{key: a.literals[0], nodes: sideNodes{exact: true}}}, a.score
		}
	case syntax.OpRepeat:
		if n.Min <= 0 {
			return nil, 0
		}
		for i, minimum := range anchorRunLengths {
			if n.Min >= minimum && classOK(n.Sub[0], i) {
				return []anchorWitness{{class: i + 1, threshold: n.Min}}, minimum
			}
		}
		fallthrough
	case syntax.OpPlus:
		w, score := requiredWitnesses(n.Sub[0])
		extra := surroundingBytes(n)
		extra.minimum = 0
		rest := repeatRest(n)
		for j := range w {
			w[j].right = w[j].right.plus(extra)
			if rest != nil {
				w[j].nodes.right = append(slices.Clip(w[j].nodes.right), rest)
			}
		}
		return w, score
	case syntax.OpConcat:
		best := 0
		idx := -1
		var chosen []anchorWitness
		for i, sub := range n.Sub {
			w, score := requiredWitnesses(sub)
			if score > best {
				best, idx, chosen = score, i, w
			}
		}
		if idx >= 0 {
			var l, r anchorSide
			for _, s := range n.Sub[:idx] {
				l = l.plus(surroundingBytes(s))
			}
			for _, s := range n.Sub[idx+1:] {
				r = r.plus(surroundingBytes(s))
			}
			for i := range chosen {
				chosen[i].left = l.plus(chosen[i].left)
				chosen[i].right = chosen[i].right.plus(r)
				nodes := &chosen[i].nodes
				nodes.left = append(slices.Clone(n.Sub[:idx]), nodes.left...)
				nodes.right = append(slices.Clip(nodes.right), n.Sub[idx+1:]...)
			}
		}
		return chosen, best
	case syntax.OpAlternate:
		var all []anchorWitness
		minScore := math.MaxInt
		for _, s := range n.Sub {
			w, score := requiredWitnesses(s)
			if score == 0 {
				return nil, 0
			}
			all = append(all, w...)
			minScore = min(minScore, score)
		}
		return all, minScore
	}
	return nil, 0
}

func hasAbsolute(n *syntax.Regexp) bool {
	switch n.Op {
	case syntax.OpBeginLine, syntax.OpBeginText, syntax.OpEndLine, syntax.OpEndText:
		return true
	}
	return slices.ContainsFunc(n.Sub, hasAbsolute)
}

func (e *Engine) buildAnchor(p *regexp.Regexp, r *compiledRule, index func(string) int, opaque bool) *anchorPlan {
	n, err := syntax.Parse(p.String(), syntax.Perl)
	if err != nil || hasAbsolute(n) || minimumMatchWidth(n) == 0 {
		return nil
	}
	w, _ := requiredWitnesses(n)
	if len(w) == 0 || len(w) > 64 {
		return nil
	}
	plan := &anchorPlan{id: e.anchorCount, pattern: p}
	e.anchorCount++
	for _, a := range w {
		if a.nodes.exact {
			a.left.expr = e.compileSide(a.nodes.left, true)
			a.right.expr = e.compileSide(a.nodes.right, false)
		}
		a.nodes = sideNodes{}
		dispatch := anchorDispatch{plan.id, a}
		if a.class > 0 {
			e.tokenPlans[a.class-1] = append(e.tokenPlans[a.class-1], dispatch)
		} else {
			id := index(a.key)
			e.prefilter.patterns[id].dispatch = append(e.prefilter.patterns[id].dispatch, dispatch)
		}
	}
	return plan
}

// Index maximal runs of ASCII decimal digits and base64-like bytes.
var anchorRunLengths = [2]int{3, 16}

func isAnchorToken(b byte, idx int) bool {
	if b >= '0' && b <= '9' {
		return true
	}
	return idx == 1 && (b|32 >= 'a' && b|32 <= 'z' || b == '+' || b == '/' || b == '_' || b == '=' || b == '-')
}

func (e *Engine) indexTokens(text string, s *scratch, budget *domain.WorkBudget) error {
	var starts [2]int
	for i := 0; i <= len(text); i++ {
		for k := 0; k < 2; k++ {
			if i < len(text) && isAnchorToken(text[i], k) {
				continue
			}
			if i-starts[k] >= anchorRunLengths[k] {
				for j := range e.tokenPlans[k] {
					d := &e.tokenPlans[k][j]
					if i-starts[k] >= d.w.threshold {
						if err := d.record(text, starts[k], i, s, budget); err != nil {
							return err
						}
					}
				}
			}
			starts[k] = i + 1
		}
	}
	return nil
}

const anchorSideCap = 4096
const anchorWindowCap = 4096

// sideBounds finds where one side of an anchor occurrence can end: by the
// side's expression when it has one, otherwise by its alphabet and width.
func sideBounds(text string, at int, side anchorSide, left bool, s *scratch, budget *domain.WorkBudget) (int, sideBound, error) {
	if side.expr != nil {
		return exprBound(text, at, side.expr, left, &s.side, budget)
	}
	pos, ok, err := anchorBounds(text, at, side, left, budget)
	if !ok {
		return pos, sideUnprovable, err
	}
	return pos, sideFound, err
}

// Verifying a window can require looking past an unbounded side. When a
// finite window cannot be proven within the cap, replay the original regexp.
// Each byte examined costs one scan byte; the walk stops where the budget
// does and charges its bytes at once.
func anchorBounds(text string, at int, side anchorSide, left bool, budget *domain.WorkBudget) (int, bool, error) {
	allowance, err := budget.RemainingScanBytes()
	if err != nil {
		return at, false, err
	}
	limit := side.width
	if limit < 0 || limit > anchorSideCap {
		limit = anchorSideCap
	}
	pos := at
	step := 1
	if left {
		step = -1
	}
	examined := 0
	for distance := 0; ; distance++ {
		index := pos
		if left {
			index--
		}
		if index < 0 || index >= len(text) || distance == side.width {
			break
		}
		if examined == allowance {
			return pos, false, budget.ChargeScanBytes(examined + 1)
		}
		examined++
		if !side.alphabet.has(text[index]) {
			break
		}
		if distance == limit {
			return pos, false, budget.ChargeScanBytes(examined)
		}
		pos += step
	}
	for pos > 0 && pos < len(text) && !utf8.RuneStart(text[pos]) {
		pos += step
	}
	return pos, true, budget.ChargeScanBytes(examined)
}

func (d *anchorDispatch) record(text string, start, end int, s *scratch, budget *domain.WorkBudget) error {
	h := &s.anchored[d.plan]
	if err := budget.ChargeVerification(0, 1); err != nil {
		return err
	}
	if h.fallback {
		return nil
	}
	w := &d.w
	if w.class == 0 {
		if w.left.minimum > 0 && (start == 0 || !w.left.last.has(text[start-1])) {
			return nil
		}
		if w.right.minimum > 0 && (end == len(text) || !w.right.first.has(text[end])) {
			return nil
		}
	}
	// A dense anchor with long neighborhoods can revisit the same bytes
	// quadratically. Cap total expansion per plan and use the full matcher.
	if h.expanded > len(text)+anchorSideCap {
		h.fallback = true
		return nil
	}
	lo, bound, err := sideBounds(text, start, w.left, true, s, budget)
	if err != nil || bound == sideImpossible {
		return err
	}
	if bound == sideUnprovable {
		h.fallback = true
		return nil
	}
	hi, bound, err := sideBounds(text, end, w.right, false, s, budget)
	if err != nil || bound == sideImpossible {
		return err
	}
	if bound == sideUnprovable {
		h.fallback = true
		return nil
	}
	h.expanded += start - lo + hi - end
	// Real context on each side preserves \b even when a width limits the
	// window inside a word. A result at an artificial edge triggers replay.
	if lo > 0 {
		_, k := utf8.DecodeLastRuneInString(text[:lo])
		lo -= k
	}
	if hi < len(text) {
		_, k := utf8.DecodeRuneInString(text[hi:])
		hi += k
	}
	win := searchWindow{start: lo, end: hi}
	if n := len(h.windows); n > 0 {
		last := &h.windows[n-1]
		if lo <= last.end && hi >= last.start {
			last.start = min(last.start, lo)
			last.end = max(last.end, hi)
			return nil
		}
	}
	if len(h.windows) >= anchorWindowCap || s.windowCount >= maxIndexedLocations {
		h.fallback = true
		return nil
	}
	h.windows = append(h.windows, win)
	s.windowCount++
	return nil
}

func (p *anchorPlan) find(text string, s *scratch, limit int, budget *domain.WorkBudget) ([][]int, bool, error) {
	h := &s.anchored[p.id]
	if h.fallback {
		return nil, false, nil
	}
	if limit == 0 {
		return nil, true, nil
	}
	wins := h.windows
	slices.SortFunc(wins, func(a, b searchWindow) int { return a.start - b.start })
	n := 0
	for _, w := range wins {
		if n > 0 && w.start <= wins[n-1].end {
			wins[n-1].end = max(wins[n-1].end, w.end)
		} else {
			wins[n] = w
			n++
		}
	}
	var out [][]int
	for _, w := range wins[:n] {
		remaining := -1
		if limit >= 0 {
			remaining = limit - len(out)
		}
		if err := budget.ChargeVerification(w.end-w.start, 1); err != nil {
			return nil, false, err
		}
		found := p.pattern.FindAllStringSubmatchIndex(text[w.start:w.end], remaining)
		for _, m := range found {
			if w.start > 0 && m[0] == 0 || w.end < len(text) && m[1] == w.end-w.start {
				return nil, false, nil
			}
			for i, x := range m {
				if x >= 0 {
					m[i] += w.start
				}
			}
			out = append(out, m)
		}
		if len(out) == limit {
			break
		}
	}
	return out, true, nil
}
