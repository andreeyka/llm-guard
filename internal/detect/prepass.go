package detect

import (
	"llm-guard/internal/catalog"
	"slices"
	"unicode/utf8"
)

const (
	maxIndexedHits      = 2048
	maxIndexedLocations = 16 * maxIndexedHits
)

type indexedKeyword struct {
	boundary catalog.KeywordBoundary
	id       int
}

type indexedPattern struct {
	length    int
	runes     int
	literal   bool
	locations bool
	keywords  []indexedKeyword
}

type prefilter struct {
	automaton
	patterns     []indexedPattern
	keywordCount int
	runePrefixes []*runePrefix
}

type literalHit struct {
	head     int
	count    int
	present  bool
	overflow bool
}

type literalLocation struct {
	start int
	next  int
}

type scratch struct {
	literals   []literalHit
	locations  []literalLocation
	keywords   []bool
	present    byteSet
	validUTF8  bool
	runeCount  int
	selected   []int
	windows    []searchWindow
	runeStarts []runeHit
	reader     matchReader
	examined   int
}

type runeHit struct {
	computed bool
	overflow bool
	starts   []int
}

func (e *Engine) compilePrepass() {
	patterns := make(map[string]int)
	keywordIDs := make(map[catalog.Keyword]int)
	var keys []string
	patternID := func(value string) int {
		if id, exists := patterns[value]; exists {
			return id
		}
		id := len(keys)
		keys = append(keys, value)
		e.prefilter.patterns = append(e.prefilter.patterns, indexedPattern{length: len(value), runes: utf8.RuneCountInString(value)})
		patterns[value] = id
		return id
	}
	indexKeywords := func(words []catalog.Keyword) []int {
		ids := make([]int, 0, len(words))
		for _, word := range words {
			id, exists := keywordIDs[word]
			if !exists {
				id = len(keywordIDs)
				keywordIDs[word] = id
				pattern := &e.prefilter.patterns[patternID(word.Value)]
				pattern.keywords = append(pattern.keywords, indexedKeyword{id: id, boundary: word.Boundary})
			}
			ids = append(ids, id)
		}
		return ids
	}
	for i := range e.rules {
		rule := &e.rules[i]
		for _, literal := range rule.matcher.analysis.literals {
			id := patternID(literal)
			p := &e.prefilter.patterns[id]
			p.literal = true
			p.locations = p.locations || rule.matcher.analysis.literalDist >= 0 && rule.matcher.anchored != nil
			rule.matcher.literals = append(rule.matcher.literals, id)
		}
		if prefix := rule.matcher.runes; prefix != nil {
			id := slices.IndexFunc(e.prefilter.runePrefixes, func(existing *runePrefix) bool {
				return prefix.common == existing.common && slices.Equal(prefix.other, existing.other)
			})
			if id < 0 {
				id = len(e.prefilter.runePrefixes)
				e.prefilter.runePrefixes = append(e.prefilter.runePrefixes, prefix)
			}
			rule.matcher.runePrefixID = id
		}
		rule.keywords = indexKeywords(rule.rule.Keywords)
		rule.negativeIDs = indexKeywords(rule.negative)
	}
	e.prefilter.automaton = buildAutomaton(keys)
	e.prefilter.keywordCount = len(keywordIDs)
	e.pool.New = func() any {
		return &scratch{
			literals:   make([]literalHit, len(keys)),
			locations:  make([]literalLocation, 0, 1024),
			keywords:   make([]bool, e.prefilter.keywordCount),
			selected:   make([]int, 0, len(e.rules)),
			runeStarts: make([]runeHit, len(e.prefilter.runePrefixes)),
		}
	}
}

func (e *Engine) prepare(text string) *scratch {
	s := e.pool.Get().(*scratch)
	s.present, s.examined = byteSet{}, 0
	s.selected = s.selected[:0]
	clear(s.keywords)
	clear(s.literals)
	s.locations = s.locations[:0]

	for i := range s.runeStarts {
		hit := &s.runeStarts[i]
		*hit = runeHit{starts: hit.starts[:0]}
	}
	for i := 0; i < len(text); i++ {
		s.present.add(text[i])
	}
	ascii := s.present.ascii()
	s.validUTF8 = ascii || utf8.ValidString(text)
	s.runeCount = len(text)
	if !ascii && e.hasRuneLimit {
		s.runeCount = utf8.RuneCountInString(text)
	}
	if len(e.prefilter.patterns) == 0 {
		return s
	}
	// Basic Cyrillic simple folding equals Python lowercase and leaves byte
	// lengths and keyword boundary classes unchanged.
	sharedFold := ascii || s.validUTF8 && s.present[3]&^(uint64(0xF)<<(0xD0-0xC0)) == 0
	emit := func(id, end int) {
		p := &e.prefilter.patterns[id]
		if p.literal {
			hit := &s.literals[id]
			hit.present = true
			if p.locations && !hit.overflow {
				if hit.count == maxIndexedHits || len(s.locations) == maxIndexedLocations {
					hit.overflow = true
				} else {
					start := end - p.length
					if !ascii {
						start = byteOffsetRunesBefore(text, end, p.runes)
					}
					s.locations = append(s.locations, literalLocation{start: start, next: hit.head})
					hit.head = len(s.locations)
					hit.count++
				}
			}
		}
		if sharedFold {
			markKeywords(s, text, p, end-p.length, end)
		}
	}
	if ascii {
		e.prefilter.scan(text, emit)
	} else {
		e.prefilter.scanFolded(text, emit)
	}
	if !sharedFold && e.prefilter.keywordCount > 0 {
		lower := pythonLower(text)
		e.prefilter.scan(lower, func(id, end int) {
			p := &e.prefilter.patterns[id]
			markKeywords(s, lower, p, end-p.length, end)
		})
	}
	return s
}

func markKeywords(s *scratch, text string, pattern *indexedPattern, start, end int) {
	for _, keyword := range pattern.keywords {
		if !s.keywords[keyword.id] && keywordBoundaryAt(text, keyword.boundary, start, end) {
			s.keywords[keyword.id] = true
		}
	}
}

func (r *compiledRule) acceptsInput(s *scratch) bool {
	if r.rule.MaxInputRunes > 0 && s.runeCount > r.rule.MaxInputRunes {
		return false
	}
	has := func(id int) bool { return s.keywords[id] }
	return (len(r.keywords) == 0 || slices.ContainsFunc(r.keywords, has)) && !slices.ContainsFunc(r.negativeIDs, has)
}
