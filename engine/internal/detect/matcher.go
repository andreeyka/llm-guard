package detect

import (
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"io"
	"regexp"
	"regexp/syntax"
	"slices"
	"unicode/utf8"
)

type regexMatcher struct {
	analysis     analysis
	presence     presenceCondition
	runes        *runePrefix
	runePrefixID int
	literals     []int
	alphabet     *runePrefix
	digitGroups  int
	runFilters   []runFilter
	full         *regexp.Regexp
	anchored     *regexp.Regexp
	withLeft     *regexp.Regexp
}

func compileMatcher(pattern *regexp.Regexp) (regexMatcher, error) {
	source := pattern.String()
	parsed, err := syntax.Parse(source, syntax.Perl)
	if err != nil {
		return regexMatcher{}, err
	}
	m := regexMatcher{analysis: analyze(parsed), presence: requiredPresence(parsed), full: pattern}
	a := m.analysis
	boundedAnchor := len(a.literals) > 0 && a.literalDist >= 0
	nonASCIIStart := a.firstBytes[0] == 0 && a.firstBytes[1] == 0
	m.digitGroups, _, _ = minDigitGroups(parsed)
	// Runs of the alphabet beat trying the expression at every position, and
	// at every occurrence of a one-byte anchor of a number.
	weakAnchor := !boundedAnchor || a.literalScore < 2 && m.digitGroups > 0
	if a.minLen > 0 && !nonASCIIStart && weakAnchor {
		if m.alphabet = compileAlphabet(parsed); m.alphabet != nil {
			m.runFilters = compileRunFilters(parsed)
			return m, nil
		}
	}
	if a.minLen == 0 || !boundedAnchor && !nonASCIIStart && (a.maxLen < 0 || a.firstBytes == allBytes) {
		return m, nil
	}
	if nonASCIIStart {
		m.runes = new(compileRunePrefix(parsed))
	}
	m.anchored, err = regexp.Compile(`\A(?:` + source + `)`)
	if err != nil {
		return regexMatcher{}, err
	}
	if a.leftContext {
		m.withLeft, err = regexp.Compile(`\A(?s:.)(?:` + source + `)`)
	}
	return m, err
}

func (m *regexMatcher) possible(text string, s *scratch) bool {
	if len(text) < m.analysis.minLen || m.analysis.minLen > 0 && !m.analysis.firstBytes.intersects(s.present) {
		return false
	}
	return m.presence.possible(s.present) && (len(m.literals) == 0 || slices.ContainsFunc(m.literals, func(id int) bool {
		return s.literals[id].present
	}))
}

// searchWindow includes both possible start limits.
type searchWindow struct {
	start int
	end   int
}

// candidateWindows reports false when the windows cannot be listed; the
// caller then searches the whole text, unless the meter ran out.
func (m *regexMatcher) candidateWindows(text string, last int, s *scratch) ([]searchWindow, bool) {
	dist := m.analysis.literalDist
	if dist < 0 || len(m.literals) == 0 {
		if m.runes == nil {
			s.windows = append(s.windows[:0], searchWindow{end: last})
			return s.windows, true
		}
		hit := &s.runeStarts[m.runePrefixID]
		if !hit.computed {
			// Indexing reads the text once; the first rule that needs it pays.
			if !s.scan.reserve(len(text)) {
				return nil, false
			}
			hit.computed = true
			for pos, r := range text {
				if m.runes.has(r) {
					if len(hit.starts) == maxIndexedHits {
						hit.overflow = true
						break
					}
					hit.starts = append(hit.starts, pos)
				}
			}
		}
		if hit.overflow {
			return nil, false
		}
		s.windows = s.windows[:0]
		for _, pos := range hit.starts {
			if pos > last {
				break
			}
			s.windows = append(s.windows, searchWindow{start: pos, end: pos})
		}
		return s.windows, true
	}
	s.windows = s.windows[:0]
	for _, id := range m.literals {
		hit := &s.literals[id]
		if hit.overflow {
			return nil, false
		}
		for at := hit.head; at != 0; {
			location := s.locations[at-1]
			at = location.next
			start := location.start
			if from := max(0, start-dist); from <= last {
				s.windows = append(s.windows, searchWindow{start: from, end: min(last, start)})
			}
		}
	}
	slices.SortFunc(s.windows, func(a, b searchWindow) int { return a.start - b.start })
	return s.windows, true
}

// find returns what FindAll would, reading only around possible matches.
// Every byte it reads is charged to the budget as it goes; when the budget
// runs out the search stops and returns the budget error.
func (m *regexMatcher) find(text string, s *scratch, limit int, budget *domain.WorkBudget) ([][]int, error) {
	s.examined = 0
	if limit == 0 {
		return nil, nil
	}
	if err := s.scan.start(budget); err != nil {
		return nil, err
	}
	matches := m.search(text, s, limit)
	if !s.scan.flush() {
		return nil, s.scan.err
	}
	return matches, nil
}

// fullSearch runs FindAll over the whole text after reserving its cost.
func (m *regexMatcher) fullSearch(text string, s *scratch, limit int) [][]int {
	if !s.scan.reserve(len(text)) {
		return nil
	}
	s.examined += len(text)
	return m.full.FindAllStringSubmatchIndex(text, limit)
}

func (m *regexMatcher) search(text string, s *scratch, limit int) [][]int {
	if m.alphabet != nil && s.validUTF8 {
		return m.findInRuns(text, s, limit)
	}
	if m.anchored == nil || !s.validUTF8 {
		return m.fullSearch(text, s, limit)
	}
	windows, ok := m.candidateWindows(text, len(text)-m.analysis.minLen, s)
	if s.scan.err != nil {
		return nil
	}
	if !ok {
		return m.fullSearch(text, s, limit)
	}
	var result [][]int
	pos := 0
	for _, window := range windows {
		pos = max(pos, window.start)
		for pos <= window.end {
			skip := m.prefixSkip(text, pos)
			read := skip
			if skip == 0 {
				read = min(m.analysis.firstRun, len(text)-pos)
			}
			if !s.scan.spend(read) {
				return nil
			}
			if skip > 0 {
				pos += skip
				continue
			}
			start, end, pattern := m.window(text, pos)
			match, complete := s.attempt(pattern, text[start:end], len(text))
			if s.scan.err != nil {
				return nil
			}
			if !complete {
				// Replay from the original start to keep non-overlap and all
				// context assertions identical to FindAll.
				return m.fullSearch(text, s, limit)
			}
			if match == nil {
				pos++
				continue
			}
			for i, index := range match {
				if index >= 0 {
					match[i] = index + start
				}
			}
			match[0] = pos
			result = append(result, match)
			if len(result) == limit {
				return result
			}
			pos = match[1]
		}
	}
	return result
}

// findInRuns serves expressions that have no literal anchor and no length
// bound, such as coordinate notation. Every byte of a match belongs to the
// expression's alphabet, so the text is cut into maximal runs of that
// alphabet and only a run that is long enough, contains the required bytes
// and has enough separate numbers is searched. Without context assertions the
// result equals FindAll over the whole text.
func (m *regexMatcher) findInRuns(text string, s *scratch, limit int) [][]int {
	var result [][]int
	charged, pos := 0, 0 // charged: bytes walked and passed to the meter
	for pos < len(text) {
		start := pos
		numbers, inNumber := 0, false
		for pos < len(text) {
			if pos-charged >= scanChunk {
				if !s.scan.spend(pos - charged) {
					return nil
				}
				charged = pos
			}
			if b := text[pos]; b < utf8.RuneSelf {
				if !m.alphabet.common[b] {
					break
				}
				digit := '0' <= b && b <= '9'
				if digit && !inNumber {
					numbers++
				}
				inNumber = digit
				pos++
				continue
			}
			r, width := utf8.DecodeRuneInString(text[pos:])
			if !m.alphabet.has(r) {
				break
			}
			inNumber = false
			pos += width
		}
		if pos == start {
			_, width := utf8.DecodeRuneInString(text[pos:])
			pos += width
			continue
		}
		if !m.runLongEnough(pos-start, numbers) {
			continue
		}
		// Only a run that may hold a match pays for its byte inventory.
		if !s.scan.spend(pos-charged) || !s.scan.spend(pos-start) {
			return nil
		}
		charged = pos
		var present byteSet
		for i := start; i < pos; i++ {
			present.add(text[i])
		}
		if !m.runPossible(pos-start, numbers, present) {
			continue
		}
		if !s.scan.reserve(pos - start) {
			return nil
		}
		s.examined += pos - start
		for _, match := range m.full.FindAllStringSubmatchIndex(text[start:pos], limit-len(result)) {
			for i, index := range match {
				if index >= 0 {
					match[i] = index + start
				}
			}
			result = append(result, match)
		}
		if len(result) == limit {
			break
		}
	}
	if !s.scan.spend(pos - charged) {
		return nil
	}
	return result
}

// runFilter holds what one branch of the expression needs from a run: its
// length, separate numbers and bytes. A run is searched when some branch
// may match inside it.
type runFilter struct {
	minLen, digitGroups int
	presence            presenceCondition
}

// Branches beyond this many are checked as one expression.
const maxRunFilters = 16

// compileRunFilters splits the expression at its first alternation, so a
// branch of numbers does not lose its count to a branch of letters.
func compileRunFilters(re *syntax.Regexp) []runFilter {
	var filters []runFilter
	for _, branch := range alternativeBranches(re) {
		groups, _, _ := minDigitGroups(branch)
		filters = append(filters, runFilter{minLen: minimumMatchWidth(branch), digitGroups: groups, presence: requiredPresence(branch)})
	}
	return filters
}

// alternativeBranches returns the expressions the first alternation on the
// top level splits re into; re itself when there is none.
func alternativeBranches(re *syntax.Regexp) []*syntax.Regexp {
	for re.Op == syntax.OpCapture {
		re = re.Sub[0]
	}
	if re.Op == syntax.OpAlternate && len(re.Sub) <= maxRunFilters {
		return re.Sub
	}
	if re.Op == syntax.OpConcat {
		for i, sub := range re.Sub {
			for sub.Op == syntax.OpCapture {
				sub = sub.Sub[0]
			}
			if sub.Op != syntax.OpAlternate || len(sub.Sub) > maxRunFilters {
				continue
			}
			branches := make([]*syntax.Regexp, len(sub.Sub))
			for j, alternative := range sub.Sub {
				parts := slices.Clone(re.Sub)
				parts[i] = alternative
				branches[j] = &syntax.Regexp{Op: syntax.OpConcat, Flags: re.Flags, Sub: parts}
			}
			return branches
		}
	}
	return []*syntax.Regexp{re}
}

// runLongEnough is runPossible without the byte inventory.
func (m *regexMatcher) runLongEnough(length, numbers int) bool {
	return length >= m.analysis.minLen && numbers >= m.digitGroups && slices.ContainsFunc(m.runFilters, func(f runFilter) bool {
		return length >= f.minLen && numbers >= f.digitGroups
	})
}

func (m *regexMatcher) runPossible(length, numbers int, present byteSet) bool {
	if length < m.analysis.minLen || numbers < m.digitGroups || !m.presence.possible(present) {
		return false
	}
	return slices.ContainsFunc(m.runFilters, func(f runFilter) bool {
		return length >= f.minLen && numbers >= f.digitGroups && f.presence.possible(present)
	})
}

func (m *regexMatcher) prefixSkip(text string, pos int) int {
	if !utf8.RuneStart(text[pos]) {
		return 1
	}
	if m.runes != nil {
		r, width := utf8.DecodeRuneInString(text[pos:])
		if !m.runes.has(r) {
			return width
		}
	}
	n := m.analysis.firstRun
	if n > len(text)-pos {
		return len(text) - pos
	}
	for i := 0; i < n; i++ {
		if !m.analysis.firstBytes.has(text[pos+i]) {
			return i + 1
		}
	}
	return 0
}

func (m *regexMatcher) window(text string, pos int) (start, end int, pattern *regexp.Regexp) {
	start, end, pattern = pos, len(text), m.anchored
	if width := m.analysis.maxLen; width >= 0 && width < len(text)-pos-utf8.UTFMax {
		// A complete rune past the largest possible match preserves right
		// context, including end-of-text and word-boundary assertions.
		end = pos + width + utf8.UTFMax
	}
	if pos != 0 && m.withLeft != nil {
		_, size := utf8.DecodeLastRuneInString(text[:pos])
		start -= size
		pattern = m.withLeft
	}
	return start, end, pattern
}

// The string matcher uses faster regexp paths for short windows. A RuneReader
// counts consumption in long windows without charging their untouched suffix.
const maxDirectMatchWindow = 128

// attempt matches one window. It reads at most what both the field cap and
// the scan budget allow, and reports false when the window needed more.
func (s *scratch) attempt(pattern *regexp.Regexp, text string, limit int) ([]int, bool) {
	remaining := min(limit-s.examined, s.scan.allowance())
	if len(text) <= maxDirectMatchWindow && len(text) <= remaining {
		s.examined += len(text)
		s.scan.spend(len(text))
		return pattern.FindStringSubmatchIndex(text), true
	}
	s.reader = matchReader{text: text, limit: remaining}
	found := pattern.FindReaderSubmatchIndex(&s.reader)
	s.examined += s.reader.read
	s.scan.spend(s.reader.read)
	valid := !s.reader.exhausted
	s.reader = matchReader{}
	return found, valid
}

type matchReader struct {
	text      string
	read      int
	limit     int
	exhausted bool
}

func (r *matchReader) ReadRune() (rune, int, error) {
	if r.read == len(r.text) {
		return 0, 0, io.EOF
	}
	codePoint, width := utf8.DecodeRuneInString(r.text[r.read:])
	if width > r.limit-r.read {
		r.exhausted = true
		return 0, 0, io.EOF
	}
	r.read += width
	return codePoint, width, nil
}
