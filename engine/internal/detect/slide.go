package detect

import (
	"regexp"
	"unicode"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// A match of a pattern that takes a fixed number of words, such as the three
// of a Russian full name, can start one word too early: in "Клиент Иванов
// Иван Иванович" the leftmost match is "Клиент Иванов Иван". When a sliding
// validator rejects it, the full search has already moved past "Иван" and
// misses "Иванов Иван Иванович". Sliding retries the rule, anchored, at each
// later word of the rejected match and keeps the first match that passes.

// compileSlide prepares the anchored pattern a rule slides with, or nil when
// none of its validators slides.
func (c *compiledRule) compileSlide() error {
	if c.assignment != nil || c.field != nil || c.opaquePattern != nil {
		return nil
	}
	for _, v := range c.validators {
		if v.slide {
			var err error
			c.slidePattern, err = regexp.Compile(`\A(?:` + c.pattern.String() + `)`)
			return err
		}
	}
	return nil
}

// slideAccepts runs the sliding validators on the value of a match.
func (r *compiledRule) slideAccepts(text string, match []int) bool {
	value := r.layout.selectValue(match)
	start, end := int(value.Start), int(value.End)
	if end <= start || start < match[0] {
		return false
	}
	for _, v := range r.validators {
		if v.normalize != nil {
			start, end = v.normalize(text, start, end)
		}
	}
	if end <= start || start < match[0] || end > len(text) {
		return false
	}
	input := validationInput{prefix: text[match[0]:start], value: text[start:end]}
	for _, v := range r.validators {
		if v.slide && !v.validate(input) {
			return false
		}
	}
	return true
}

// slide replaces each match its sliding validators reject with the first
// accepted match starting at a later word inside it, if there is one.
func (r *compiledRule) slide(text string, matches [][]int, budget *domain.WorkBudget) ([][]int, error) {
	var out [][]int
	for i, m := range matches {
		if r.slideAccepts(text, m) {
			if out != nil {
				out = append(out, m)
			}
			continue
		}
		if out == nil {
			out = append(make([][]int, 0, len(matches)), matches[:i]...)
		}
		for pos := nextWord(text, m[0], m[1]); pos < m[1]; pos = nextWord(text, pos, m[1]) {
			if err := budget.ChargeVerification(m[1]-pos, 1); err != nil {
				return nil, err
			}
			sub := r.slidePattern.FindStringSubmatchIndex(text[pos:])
			if sub == nil {
				continue
			}
			for j := range sub {
				if sub[j] >= 0 {
					sub[j] += pos
				}
			}
			if r.slideAccepts(text, sub) {
				out = append(out, sub)
				break
			}
		}
	}
	if out == nil {
		return matches, nil
	}
	return out, nil
}

// nextWord returns the start of the word after the one at pos, or end.
func nextWord(text string, pos, end int) int {
	word := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }
	inWord := true
	for pos < end {
		r, width := utf8.DecodeRuneInString(text[pos:])
		if word(r) {
			if !inWord {
				return pos
			}
		} else {
			inWord = false
		}
		pos += width
	}
	return end
}
