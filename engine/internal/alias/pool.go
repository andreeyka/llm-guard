package alias

import (
	"encoding/binary"
	"maps"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// poolMasker replaces a value with an entry of a pool dataset. It knows no
// grammar: the value's forms come from its lexicon (the entry a lexicon rule
// found, else a lookup or a guess the dataset declares), and a replacement
// must keep apart every pair of forms the value keeps apart, so that each of
// its forms restores to the right original form.
type poolMasker struct {
	pool, lexicon *catalog.Table
	byShape       map[string][]int
	// compatible caches the entries that can replace each source shape.
	compatible sync.Map // string -> []int
}

func newPool(pool, lexicon *catalog.Table) *poolMasker {
	p := &poolMasker{pool: pool, lexicon: lexicon, byShape: map[string][]int{}}
	for i := range pool.Len() {
		p.byShape[pool.Shape(i)] = append(p.byShape[pool.Shape(i)], i)
	}
	return p
}

// shapeOf writes form i as the index of the first form equal to it.
func shapeOf(forms []string) string {
	var b strings.Builder
	for _, f := range forms {
		b.WriteByte(byte('a' + slices.Index(forms, f)))
	}
	return b.String()
}

// refines reports whether target keeps apart every pair source keeps apart.
func refines(target, source string) bool {
	for i := range source {
		for j := i + 1; j < len(source); j++ {
			if source[i] != source[j] && target[i] == target[j] {
				return false
			}
		}
	}
	return true
}

// candidates are the entries of the source's own shape, or else every entry
// that keeps its forms apart.
func (p *poolMasker) candidates(shape string) []int {
	if cached, ok := p.compatible.Load(shape); ok {
		return cached.([]int)
	}
	entries := p.byShape[shape]
	if len(entries) == 0 {
		for _, target := range slices.Sorted(maps.Keys(p.byShape)) {
			if refines(target, shape) {
				entries = append(entries, p.byShape[target]...)
			}
		}
		slices.Sort(entries)
	}
	p.compatible.Store(shape, entries)
	return entries
}

// paradigm returns the forms of the value and the slot it is written in.
func (p *poolMasker) paradigm(v domain.Value, original, before string) ([]string, int) {
	var forms []string
	slot := 0
	switch {
	case p.lexicon != nil && v.Lexeme.Found() && int(v.Lexeme.Entry) <= p.lexicon.Len():
		forms, slot = p.lexicon.Entry(int(v.Lexeme.Entry)-1), int(v.Lexeme.Slot)
	case p.lexicon != nil:
		forms, slot = p.lexicon.Paradigm(original)
	default:
		forms = slices.Repeat([]string{original}, p.pool.Arity)
	}
	if p.lexicon != nil {
		if hint, ok := p.lexicon.Hint(lastWord(before)); ok && hint < len(forms) && strings.EqualFold(forms[hint], original) {
			slot = hint
		}
	}
	return forms, slot
}

// lastWord is the run of letters that ends the text, spaces aside.
func lastWord(before string) string {
	before = strings.TrimRightFunc(before, unicode.IsSpace)
	if at := strings.LastIndexFunc(before, func(r rune) bool { return !unicode.IsLetter(r) }); at >= 0 {
		_, w := utf8.DecodeRuneInString(before[at:])
		before = before[at+w:]
	}
	return before
}

func (p *poolMasker) generate(r request, before string) (Candidate, bool) {
	source, slot := p.paradigm(r.value, r.original, before)
	if len(source) != p.pool.Arity || slot >= len(source) {
		return Candidate{}, false
	}
	entries := p.candidates(shapeOf(source))
	if len(entries) == 0 {
		return Candidate{}, false
	}
	seed := seedFor(r.key, r.value.Type, source[0])
	pick := (int(binary.BigEndian.Uint32(seed[:4])%uint32(len(entries))) + r.attempt) % len(entries)
	target := slices.Clone(p.pool.Entry(entries[pick]))
	forms := make(map[string]string, 4*len(target))
	first, _ := utf8.DecodeRuneInString(r.original)
	for i := range source {
		if first < utf8.RuneSelf {
			target[i] = p.pool.Transliterate(target[i])
		}
		target[i] = matchCase(target[i], r.original)
		from := matchCase(source[i], r.original)
		forms[target[i]] = from
		if p.pool.CaseVariants() {
			forms[strings.ToUpper(target[i])] = strings.ToUpper(from)
			forms[strings.ToLower(target[i])] = strings.ToLower(from)
			proper := source[i]
			if proper == strings.ToUpper(proper) || proper == strings.ToLower(proper) {
				proper = titleFirst(proper)
			}
			forms[titleFirst(target[i])] = proper
		}
	}
	forms[target[slot]] = r.original
	return Candidate{target[slot], forms}, true
}
