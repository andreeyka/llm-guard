package detect

import (
	"encoding/binary"
	"fmt"
	"math"
	"regexp/syntax"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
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
// The side runs on a lazy DFA over its compiled program rather than on
// regexp: most occurrences end at the first or second rune, where a regexp
// call costs more than the match, and printing a side for regexp.Compile
// costs milliseconds per negated class (the printer checks case folding
// rune by rune).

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

// sideExpr bounds one unbounded side of a literal anchor. It runs as a
// lazy DFA: a state is the set of program threads alive after the runes
// read so far, built on first use and shared by every Detect call. ASCII
// transitions are cached in the state; others step the threads and look the
// resulting state up. A side that grows past sideStateCap states keeps
// stepping without caching.
type sideExpr struct {
	prog  *syntax.Prog
	start *sideState
	mu    sync.RWMutex
	// states holds every cached state by its encoded thread set, at most
	// stateCap of them.
	states   map[string]*sideState
	stateCap int
}

const sideStateCap = 256

type sideState struct {
	// pcs are the rune instructions of the live threads, sorted; none
	// means the side cannot read further.
	pcs []uint32
	// matched reports that a match ends where this state was entered.
	matched bool
	ascii   [utf8.RuneSelf]atomic.Pointer[sideState]
}

// sideKey names a side by the identity of its nodes. Witnesses of one
// concatenation or alternation share their side nodes, so a dictionary of
// hundreds of words compiles its side once. An address names a node only
// while the node is alive: the expression tree of one rule is garbage once
// its anchor plan is built, and the next rule's tree can reuse its memory.
// Each cache entry therefore keeps its nodes alive, and a hit must name
// the same nodes.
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

// sideEntry is a cached side and the nodes its key names.
type sideEntry struct {
	nodes []*syntax.Regexp
	left  bool
	expr  *sideExpr
}

// compileSide builds the matcher of one unbounded side; nil when the side
// is bounded or cannot be expressed.
func (e *Engine) compileSide(nodes []*syntax.Regexp, left bool) *sideExpr {
	key := sideKey(nodes, left)
	if c, ok := e.sideExpressions[key]; ok && c.left == left && slices.Equal(c.nodes, nodes) {
		return c.expr
	}
	x := buildSide(nodes, left)
	if e.sideExpressions == nil {
		e.sideExpressions = make(map[string]sideEntry)
	}
	e.sideExpressions[key] = sideEntry{nodes: slices.Clone(nodes), left: left, expr: x}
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
	x := &sideExpr{prog: prog, states: make(map[string]*sideState), stateCap: sideStateCap}
	var m sideMachine
	m.reset(len(prog.Inst))
	matched := x.add(&m.next, uint32(prog.Start), &m)
	x.start, _ = x.state(&m, matched)
	return x
}

// sideMachine is the scratch of a side match: the thread list being built,
// the generation marks that keep it free of duplicates, and a key buffer.
type sideMachine struct {
	next []uint32
	mark []uint32
	gen  uint32
	key  []byte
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
	m.next = m.next[:0]
}

// state returns the state of the threads in m.next and whether it is
// cached. Past the cap a new state is built per step and never linked from
// another, so the cache stays bounded.
func (x *sideExpr) state(m *sideMachine, matched bool) (*sideState, bool) {
	slices.Sort(m.next)
	m.key = m.key[:0]
	if matched {
		m.key = append(m.key, 1)
	}
	for _, pc := range m.next {
		m.key = binary.LittleEndian.AppendUint32(m.key, pc)
	}
	x.mu.RLock()
	st := x.states[string(m.key)]
	x.mu.RUnlock()
	if st != nil {
		return st, true
	}
	st = &sideState{pcs: slices.Clone(m.next), matched: matched}
	x.mu.Lock()
	defer x.mu.Unlock()
	if cached := x.states[string(m.key)]; cached != nil {
		return cached, true
	}
	if len(x.states) >= x.stateCap {
		return st, false
	}
	x.states[string(m.key)] = st
	return st, true
}

// step returns the state after reading c in st.
func (x *sideExpr) step(st *sideState, c rune, m *sideMachine) *sideState {
	if c < utf8.RuneSelf {
		if next := st.ascii[c].Load(); next != nil {
			return next
		}
	}
	m.reset(len(x.prog.Inst))
	matched := false
	for _, pc := range st.pcs {
		if i := &x.prog.Inst[pc]; takes(i, c) && x.add(&m.next, i.Out, m) {
			matched = true
		}
	}
	next, cached := x.state(m, matched)
	if cached && c < utf8.RuneSelf {
		st.ascii[c].Store(next)
	}
	return next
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
	st := x.start
	longest = -1
	if st.matched {
		longest = 0
	}
	for len(st.pcs) > 0 {
		var c rune
		var width int
		if left && at-read > 0 {
			if c = rune(text[at-read-1]); c < utf8.RuneSelf {
				width = 1
			} else {
				c, width = utf8.DecodeLastRuneInString(text[:at-read])
			}
		} else if !left && at+read < len(text) {
			if c = rune(text[at+read]); c < utf8.RuneSelf {
				width = 1
			} else {
				c, width = utf8.DecodeRuneInString(text[at+read:])
			}
		}
		if width == 0 {
			break
		}
		if read+width > limit {
			return longest, read, true
		}
		read += width
		st = x.step(st, c, m)
		if st.matched {
			longest = read
		}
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
