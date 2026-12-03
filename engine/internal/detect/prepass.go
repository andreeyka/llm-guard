package detect

import (
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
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
	dispatch  []anchorDispatch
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
	anchored    []anchorHits
	windowCount int
	literals    []literalHit
	locations   []literalLocation
	keywords    []bool
	present     byteSet
	validUTF8   bool
	runeCount   int
	selected    []int
	windows     []searchWindow
	lexemes     []domain.Lexeme
	runeStarts  []runeHit
	reader      matchReader
	side        sideMachine
	examined    int
	scan        scanMeter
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
		if rule.lexicon != nil {
			rule.lexicon.literals = rule.lexicon.literals[:0]
			for _, form := range rule.lexicon.forms {
				id := patternID(form)
				e.prefilter.patterns[id].literal = true
				rule.lexicon.literals = append(rule.lexicon.literals, id)
			}
			rule.keywords = indexKeywords(rule.rule.Keywords)
			rule.negativeIDs = indexKeywords(rule.negative)
			continue
		}
		rule.anchorPlan = e.buildAnchor(rule.pattern, rule, patternID, false)
		if rule.opaquePattern != nil {
			rule.opaqueAnchor = e.buildAnchor(rule.opaquePattern, rule, patternID, true)
		}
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
	e.sideExpressions = nil
	e.prefilter.automaton = buildAutomaton(keys)
	e.prefilter.keywordCount = len(keywordIDs)
	e.pool.New = func() any {
		return &scratch{
			anchored:   make([]anchorHits, e.anchorCount),
			literals:   make([]literalHit, len(keys)),
			locations:  make([]literalLocation, 0, 1024),
			keywords:   make([]bool, e.prefilter.keywordCount),
			selected:   make([]int, 0, len(e.rules)),
			runeStarts: make([]runeHit, len(e.prefilter.runePrefixes)),
		}
	}
}

func (e *Engine) prepare(text string, budget *domain.WorkBudget) (*scratch, error) {
	s := e.pool.Get().(*scratch)
	if err := e.indexText(text, s, budget); err != nil {
		e.pool.Put(s)
		return nil, err
	}
	return s, nil
}

func (e *Engine) indexText(text string, s *scratch, budget *domain.WorkBudget) error {
	if err := budget.ChargeVerification(len(text), 1); err != nil {
		return err
	}
	s.windowCount = 0
	for i := range s.anchored {
		h := &s.anchored[i]
		if cap(h.windows) > 256 {
			h.windows = nil
		}
		*h = anchorHits{windows: h.windows[:0]}
	}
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
	if !ascii {
		if err := budget.ChargeVerification(len(text), 1); err != nil {
			return err
		}
	}
	s.validUTF8 = ascii || utf8.ValidString(text)
	s.runeCount = len(text)
	if !ascii && e.hasRuneLimit {
		if err := budget.ChargeVerification(len(text), 1); err != nil {
			return err
		}
		s.runeCount = utf8.RuneCountInString(text)
	}
	if s.validUTF8 && (len(e.tokenPlans[0]) > 0 || len(e.tokenPlans[1]) > 0) {
		if err := budget.ChargeVerification(len(text), 1); err != nil {
			return err
		}
		if err := e.indexTokens(text, s, budget); err != nil {
			return err
		}
	}
	if len(e.prefilter.patterns) == 0 {
		return nil
	}
	// Basic Cyrillic simple folding equals Python lowercase and leaves byte
	// lengths and keyword boundary classes unchanged.
	sharedFold := ascii || s.validUTF8 && s.present[3]&^(uint64(0xF)<<(0xD0-0xC0)) == 0
	emit := func(id, end int) error {
		p := &e.prefilter.patterns[id]
		hit := &s.literals[id]
		locate := p.literal && p.locations && !hit.overflow
		dispatch := len(p.dispatch) > 0 && s.validUTF8
		start := end - p.length
		if !ascii && (dispatch || locate) {
			// Folding may have changed the width of a matched rune.
			// Walking backwards reads at most four source bytes per rune.
			if err := budget.ChargeVerification(p.runes, utf8.UTFMax); err != nil {
				return err
			}
			start = byteOffsetRunesBefore(text, end, p.runes)
		}
		if dispatch {
			for i := range p.dispatch {
				if err := p.dispatch[i].record(text, start, end, s, budget); err != nil {
					return err
				}
			}
		}
		if p.literal {
			hit.present = true
		}
		if locate {
			if hit.count == maxIndexedHits || len(s.locations) == maxIndexedLocations {
				hit.overflow = true
			} else {
				s.locations = append(s.locations, literalLocation{start: start, next: hit.head})
				hit.head = len(s.locations)
				hit.count++
			}
		}
		if sharedFold {
			markKeywords(s, text, p, end-p.length, end)
		}
		return nil
	}
	if err := budget.ChargeVerification(len(text), 1); err != nil {
		return err
	}
	scan := e.prefilter.scan
	if !ascii {
		scan = e.prefilter.scanFolded
	}
	if err := scan(text, emit); err != nil {
		return err
	}
	if !sharedFold && e.prefilter.keywordCount > 0 {
		if err := budget.ChargeVerification(len(text), 1); err != nil {
			return err
		}
		lower := pythonLower(text)
		if err := budget.ChargeVerification(len(lower), 1); err != nil {
			return err
		}
		return e.prefilter.scan(lower, func(id, end int) error {
			p := &e.prefilter.patterns[id]
			markKeywords(s, lower, p, end-p.length, end)
			return nil
		})
	}
	return nil
}

func markKeywords(s *scratch, text string, pattern *indexedPattern, start, end int) {
	for _, keyword := range pattern.keywords {
		if !s.keywords[keyword.id] && keywordBoundaryAt(text, keyword.boundary, start, end) {
			s.keywords[keyword.id] = true
		}
	}
}

// possible reports whether the rule can match text at all.
func (r *compiledRule) possible(text string, s *scratch) bool {
	if r.lexicon != nil {
		return r.lexicon.possible(s)
	}
	return r.matcher.possible(text, s)
}

func (r *compiledRule) acceptsInput(s *scratch) bool {
	if r.rule.MaxInputRunes > 0 && s.runeCount > r.rule.MaxInputRunes {
		return false
	}
	has := func(id int) bool { return s.keywords[id] }
	return (len(r.keywords) == 0 || slices.ContainsFunc(r.keywords, has)) && !slices.ContainsFunc(r.negativeIDs, has)
}
