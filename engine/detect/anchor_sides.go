package detect

import (
	"io"
	"regexp"
	"regexp/syntax"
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

// compileSide builds the matcher of one unbounded side; nil when the side
// is bounded or cannot be expressed.
func (e *Engine) compileSide(nodes []*syntax.Regexp, left bool) *regexp.Regexp {
	side := concatNodes(nodes)
	if sideAssertion(side) || maxMatchWidth(side) >= 0 {
		return nil
	}
	if left {
		side = reversed(side)
	}
	source := `\A(?:` + side.String() + `)`
	if re, ok := e.sideExpressions[source]; ok {
		return re
	}
	re, err := regexp.Compile(source)
	if err != nil {
		return nil
	}
	re.Longest()
	if e.sideExpressions == nil {
		e.sideExpressions = make(map[string]*regexp.Regexp)
	}
	e.sideExpressions[source] = re
	return re
}

type sideBound int

const (
	sideFound      sideBound = iota // the side ends at the returned position
	sideUnprovable                  // the side may reach past the cap
	sideImpossible                  // no match can have this occurrence as its witness
)

// sideReader reads runes from at towards one end of text, at most limit
// bytes; exhausted reports that the expression asked for more.
type sideReader struct {
	text      string
	at        int
	left      bool
	read      int
	limit     int
	exhausted bool
}

func (r *sideReader) ReadRune() (rune, int, error) {
	var c rune
	var width int
	if r.left {
		if r.at-r.read <= 0 {
			return 0, 0, io.EOF
		}
		c, width = utf8.DecodeLastRuneInString(r.text[:r.at-r.read])
	} else {
		if r.at+r.read >= len(r.text) {
			return 0, 0, io.EOF
		}
		c, width = utf8.DecodeRuneInString(r.text[r.at+r.read:])
	}
	if r.read+width > r.limit {
		r.exhausted = true
		return 0, 0, io.EOF
	}
	r.read += width
	return c, width, nil
}

// exprBound matches a side expression from the anchor edge at. Every byte
// the expression reads is charged; it reads at most the side cap.
func exprBound(text string, at int, expr *regexp.Regexp, left bool, budget *domain.WorkBudget) (int, sideBound, error) {
	allowance, err := budget.RemainingScanBytes()
	if err != nil {
		return at, sideUnprovable, err
	}
	reader := sideReader{text: text, at: at, left: left, limit: min(anchorSideCap, allowance+1)}
	loc := expr.FindReaderIndex(&reader)
	if err := budget.ChargeScanBytes(reader.read); err != nil {
		return at, sideUnprovable, err
	}
	switch {
	case reader.exhausted:
		return at, sideUnprovable, nil
	case loc == nil:
		return at, sideImpossible, nil
	case left:
		return at - loc[1], sideFound, nil
	default:
		return at + loc[1], sideFound, nil
	}
}
