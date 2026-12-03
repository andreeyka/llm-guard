package detect

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// lexiconMatcher finds the forms of a dataset in text without regard to
// case, with an Aho–Corasick automaton over the folded forms. A match
// carries the entry and slot of its form, so masking never looks it up again.
type lexiconMatcher struct {
	automaton automaton
	forms     []string
	refs      []domain.Lexeme
	runes     []int
	// literals are the forms' IDs in the engine prefilter: the shared scan
	// tells whether any form occurs before this matcher reads the text.
	literals []int
}

// lexiconHit is one occurrence of a form.
type lexiconHit struct {
	start, end int
	ref        domain.Lexeme
}

func compileLexicon(t *catalog.Table) *lexiconMatcher {
	m := &lexiconMatcher{}
	for form, ref := range t.Forms {
		folded := foldString(form)
		if slices.Contains(m.forms, folded) {
			continue
		}
		m.forms = append(m.forms, folded)
		m.refs = append(m.refs, ref)
		m.runes = append(m.runes, utf8.RuneCountInString(folded))
	}
	m.automaton = buildAutomaton(m.forms)
	return m
}

// foldString folds a form the way scanFolded folds text.
func foldString(s string) string {
	var b strings.Builder
	for _, r := range s {
		b.WriteRune(foldRune(r))
	}
	return b.String()
}

func (m *lexiconMatcher) possible(s *scratch) bool {
	return slices.ContainsFunc(m.literals, func(id int) bool { return s.literals[id].present })
}

// find returns the leftmost, longest forms that satisfy the boundary, as
// whole matches, and leaves their lexemes in s.lexemes in the same order.
func (m *lexiconMatcher) find(text string, s *scratch, limit int, boundary catalog.Boundary, budget *domain.WorkBudget) ([][]int, error) {
	s.lexemes = s.lexemes[:0]
	if limit == 0 {
		return nil, nil
	}
	if err := budget.ChargeVerification(len(text), 1); err != nil {
		return nil, err
	}
	var hits []lexiconHit
	emit := func(pattern, end int) error {
		hits = append(hits, lexiconHit{start: byteOffsetRunesBefore(text, end, m.runes[pattern]), end: end, ref: m.refs[pattern]})
		return nil
	}
	if s.present.ascii() {
		_ = m.automaton.scan(text, emit)
	} else {
		_ = m.automaton.scanFolded(text, emit)
	}
	slices.SortFunc(hits, func(a, b lexiconHit) int { return cmp.Or(cmp.Compare(a.start, b.start), cmp.Compare(b.end, a.end)) })
	bounds := textBoundaries{text: text}
	var matches [][]int
	last := 0
	for _, h := range hits {
		if h.start < last || !bounds.valid(h.start, h.end, h.end, boundary) {
			continue
		}
		matches = append(matches, []int{h.start, h.end})
		s.lexemes = append(s.lexemes, h.ref)
		last = h.end
		if len(matches) == limit {
			break
		}
	}
	return matches, nil
}

// lexiconPattern stands in for the expression of a lexicon rule where the
// compiler needs one, such as the capture names of its layout.
var lexiconPattern = regexp.MustCompile(`(?s:.+)`)

// precededWindow bounds the text NotPrecededBy reads: the match's own line,
// at most this many bytes back.
const precededWindow = 256

// precededBy reports whether the expression matches the text of the line
// that ends at start.
func precededBy(expr *regexp.Regexp, text string, start int, budget *domain.WorkBudget) (bool, error) {
	from := max(0, start-precededWindow)
	if line := strings.LastIndexByte(text[from:start], '\n'); line >= 0 {
		from += line + 1
	}
	for from < start && !utf8.RuneStart(text[from]) {
		from++
	}
	if err := budget.ChargeVerification(start-from, 1); err != nil {
		return false, err
	}
	return expr.MatchString(text[from:start]), nil
}
