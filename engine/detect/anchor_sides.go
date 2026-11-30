package detect

import (
	"fmt"
	"math"
	"regexp/syntax"
	"strings"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/engine/domain"
)

// An unbounded side of a literal anchor, such as a leading (word, )* list or
// a trailing (, apartment)* tail, makes the alphabet walk run to the side cap
// on ordinary prose, and the plan falls back to the full expression. Such a
// side is bounded by its own expression instead: the right side is matched
// forward from the anchor, the left side reversed, reading the text backwards
// from the anchor. The longest match is the farthest a match that has this
// anchor occurrence as its witness can reach; no match means no match uses
// it.
//
// The side runs on a small Pike machine over its compiled program rather
// than on regexp: most occurrences end at the first or second rune, where
// a regexp call costs more than the match, and printing a side for
// regexp.Compile costs milliseconds per negated class (the printer checks
// case folding rune by rune).

// sideNodes are the parts of an expression on one side of a witness, in
// text order, from the outermost concatenation inwards.
type sideNodes struct {
	left, right []*syntax.Regexp
	// exact is false when the witness is a token run: its occurrence is the
	// maximal run, and the expression's run may start or end inside it.
	exact bool
}

func concatNodes(nodes []*syntax.Regexp) *syntax.Regexp {
	switch len(nodes) {
	case 0:
		return &syntax.Regexp{Op: syntax.OpEmptyMatch}
	case 1:
		return nodes[0]
	}
	return &syntax.Regexp{Op: syntax.OpConcat, Sub: nodes}
}

// repeatRest is what may follow the first iteration of a repetition.
func repeatRest(n *syntax.Regexp) *syntax.Regexp {
	switch {
	case n.Op == syntax.OpPlus || n.Op == syntax.OpRepeat && n.Max < 0:
		return &syntax.Regexp{Op: syntax.OpStar, Flags: n.Flags, Sub: n.Sub[:1]}
	case n.Op == syntax.OpRepeat && n.Max > 1:
		return &syntax.Regexp{Op: syntax.OpRepeat, Flags: n.Flags, Min: 0, Max: n.Max - 1, Sub: n.Sub[:1]}
	}
	return nil
}

// sideAssertion reports whether a side looks at text it does not consume.
// A side expression starts at the anchor and cannot see across it.
func sideAssertion(n *syntax.Regexp) bool {
	switch n.Op {
	case syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return true
	}
	for _, sub := range n.Sub {
		if sideAssertion(sub) {
			return true
		}
	}
	return false
}

// reversed returns an expression that matches the reverse of every string
// n matches. Captures are dropped; assertions are not supported.
func reversed(n *syntax.Regexp) *syntax.Regexp {
	r := *n
	switch n.Op {
	case syntax.OpLiteral:
		r.Rune = make([]rune, len(n.Rune))
		for i, c := range n.Rune {
			r.Rune[len(n.Rune)-1-i] = c
		}
		return &r
	case syntax.OpCapture:
		return reversed(n.Sub[0])
	}
	r.Sub = make([]*syntax.Regexp, len(n.Sub))
	for i, sub := range n.Sub {
		r.Sub[i] = reversed(sub)
	}
	if n.Op == syntax.OpConcat {
		for i, j := 0, len(r.Sub)-1; i < j; i, j = i+1, j-1 {
			r.Sub[i], r.Sub[j] = r.Sub[j], r.Sub[i]
		}
	}
	return &r
}

// sideExpr bounds one unbounded side of a literal anchor.
type sideExpr struct {
	prog *syntax.Prog
	// start is the closure of the program's start: the rune instructions
	// that can read the first rune. nullable reports an empty match.
	start    []uint32
	nullable bool
}

// sideKey names a side by the identity of its nodes. Witnesses of one
// concatenation or alternation share their side nodes, so a dictionary of
// hundreds of words compiles its side once.
func sideKey(nodes []*syntax.Regexp, left bool) string {
	var b strings.Builder
	if left {
		b.WriteByte('<')
	}
	for _, n := range nodes {
		fmt.Fprintf(&b, "%p,", n)
	}
	return b.String()
}

// compileSide builds the matcher of one unbounded side; nil when the side
// is bounded or cannot be expressed.
func (e *Engine) compileSide(nodes []*syntax.Regexp, left bool) *sideExpr {
	key := sideKey(nodes, left)
	if x, ok := e.sideExpressions[key]; ok {
		return x
	}
	x := buildSide(nodes, left)
	if e.sideExpressions == nil {
		e.sideExpressions = make(map[string]*sideExpr)
	}
	e.sideExpressions[key] = x
	return x
}

func buildSide(nodes []*syntax.Regexp, left bool) *sideExpr {
	side := concatNodes(nodes)
	if sideAssertion(side) || maxMatchWidth(side) >= 0 {
		return nil
	}
	if left {
		side = reversed(side)
	}
	return newSideExpr(side)
}

// newSideExpr compiles a side read from its start; nil when it needs an
// assertion.
func newSideExpr(side *syntax.Regexp) *sideExpr {
	prog, err := syntax.Compile(side.Simplify())
	if err != nil {
		return nil
	}
	for _, i := range prog.Inst {
		if i.Op == syntax.InstEmptyWidth {
			return nil
		}
	}
	x := &sideExpr{prog: prog}
	var m sideMachine
	m.reset(len(prog.Inst))
	x.nullable = x.add(&x.start, uint32(prog.Start), &m)
	return x
}

// sideMachine is the scratch of a side match: two thread lists and the
// generation marks that keep each list free of duplicates.
type sideMachine struct {
	cur, next []uint32
	mark      []uint32
	gen       uint32
}

func (m *sideMachine) reset(size int) {
	if len(m.mark) < size {
		m.mark = make([]uint32, size)
		m.gen = 0
	}
	if m.gen == math.MaxUint32 {
		clear(m.mark)
		m.gen = 0
	}
	m.gen++
}

// add follows the empty transitions from pc, appends the rune
// instructions reached and reports whether the match instruction is.
func (x *sideExpr) add(list *[]uint32, pc uint32, m *sideMachine) bool {
	if m.mark[pc] == m.gen {
		return false
	}
	m.mark[pc] = m.gen
	i := &x.prog.Inst[pc]
	switch i.Op {
	case syntax.InstAlt, syntax.InstAltMatch:
		out := x.add(list, i.Out, m)
		return x.add(list, i.Arg, m) || out
	case syntax.InstNop, syntax.InstCapture:
		return x.add(list, i.Out, m)
	case syntax.InstMatch:
		return true
	case syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
		*list = append(*list, pc)
	}
	return false
}

// longest returns the length of the longest match of the side read from at
// (backwards when left), -1 when there is none, the bytes it read and
// whether it needed more than limit bytes. It reads a rune only while some
// thread can take it, decoding as the matcher does.
func (x *sideExpr) longest(text string, at int, left bool, limit int, m *sideMachine) (longest, read int, exhausted bool) {
	longest = -1
	if x.nullable {
		longest = 0
	}
	m.cur = append(m.cur[:0], x.start...)
	for len(m.cur) > 0 {
		var c rune
		var width int
		if left && at-read > 0 {
			c, width = utf8.DecodeLastRuneInString(text[:at-read])
		} else if !left && at+read < len(text) {
			c, width = utf8.DecodeRuneInString(text[at+read:])
		}
		if width == 0 {
			break
		}
		if read+width > limit {
			return longest, read, true
		}
		read += width
		m.reset(len(x.prog.Inst))
		m.next = m.next[:0]
		matched := false
		for _, pc := range m.cur {
			if i := &x.prog.Inst[pc]; takes(i, c) && x.add(&m.next, i.Out, m) {
				matched = true
			}
		}
		if matched {
			longest = read
		}
		m.cur, m.next = m.next, m.cur
	}
	return longest, read, false
}

// takes reports whether a rune instruction accepts c; MatchRune covers only
// the instructions that list their runes.
func takes(i *syntax.Inst, c rune) bool {
	switch i.Op {
	case syntax.InstRuneAny:
		return true
	case syntax.InstRuneAnyNotNL:
		return c != '\n'
	}
	return i.MatchRune(c)
}

type sideBound int

const (
	sideFound      sideBound = iota // the side ends at the returned position
	sideUnprovable                  // the side may reach past the cap
	sideImpossible                  // no match can have this occurrence as its witness
)

// exprBound matches a side expression from the anchor edge at. Every byte
// the expression reads is charged; it reads at most the side cap.
func exprBound(text string, at int, side *sideExpr, left bool, m *sideMachine, budget *domain.WorkBudget) (int, sideBound, error) {
	allowance, err := budget.RemainingScanBytes()
	if err != nil {
		return at, sideUnprovable, err
	}
	longest, read, exhausted := side.longest(text, at, left, min(anchorSideCap, allowance+1), m)
	if err := budget.ChargeScanBytes(read); err != nil {
		return at, sideUnprovable, err
	}
	switch {
	case exhausted:
		return at, sideUnprovable, nil
	case longest < 0:
		return at, sideImpossible, nil
	case left:
		return at - longest, sideFound, nil
	default:
		return at + longest, sideFound, nil
	}
}
