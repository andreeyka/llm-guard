package detect

import (
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/placeholder"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/language"
	"golang.org/x/text/transform"
)

// pythonLower uses Unicode default full lowercase for source-policy comparisons.
func pythonLower(text string) string {
	if lower, ok := asciiLower(text); ok {
		return lower
	}
	caser := cases.Lower(language.Und)
	src := []byte(text)
	dst := make([]byte, len(src))
	for {
		// Final sigma needs the preceding word context. String can split the
		// input, and Bytes can resume midway through a word after expansion.
		nDst, nSrc, err := caser.Transform(dst, src, true)
		if err == transform.ErrShortDst {
			caser.Reset()
			dst = make([]byte, 2*len(dst))
			continue
		}
		// The root caser consumes all input at EOF, including malformed UTF-8.
		if err != nil || nSrc != len(src) {
			panic("incomplete Unicode lowercase transform")
		}
		return string(dst[:nDst])
	}
}

// asciiLower lowers ASCII text as Python does, allocating only when an
// upper-case letter is present. It reports false for any other text.
func asciiLower(text string) (string, bool) {
	upper := false
	for i := 0; i < len(text); i++ {
		b := text[i]
		if b >= utf8.RuneSelf {
			return "", false
		}
		upper = upper || 'A' <= b && b <= 'Z'
	}
	if !upper {
		return text, true
	}
	lower := []byte(text)
	for i, b := range lower {
		if 'A' <= b && b <= 'Z' {
			lower[i] = b + 'a' - 'A'
		}
	}
	return string(lower), true
}

func keywordMatches(text string, k catalog.Keyword) bool {
	needle := k.Value
	for offset := 0; offset <= len(text)-len(needle); {
		relative := strings.Index(text[offset:], needle)
		if relative < 0 {
			return false
		}
		start := offset + relative
		end := start + len(needle)
		if keywordBoundaryAt(text, k.Boundary, start, end) {
			return true
		}
		offset = start + 1
	}
	return false
}

func keywordBoundaryAt(text string, boundary catalog.KeywordBoundary, start, end int) bool {
	lead := boundary == catalog.KeywordBoth || boundary == catalog.KeywordLeading
	trail := boundary == catalog.KeywordBoth || boundary == catalog.KeywordTrailing
	return (!lead || !isKeywordBoundaryRune(runeBefore(text, start))) && (!trail || !isKeywordBoundaryRune(runeAt(text, end)))
}

func isKeywordBoundaryRune(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r >= 'Ѐ' && r <= 'ӿ'
}

func runeBefore(text string, offset int) rune {
	if offset <= 0 {
		return 0
	}
	r, _ := utf8.DecodeLastRuneInString(text[:offset])
	return r
}

func runeAt(text string, offset int) rune {
	if offset >= len(text) {
		return 0
	}
	r, _ := utf8.DecodeRuneInString(text[offset:])
	return r
}

type textBoundaries struct {
	text        string
	protected   []placeholder.Token
	uriSegments []domain.Span
	uriScanned  bool
}

func (b *textBoundaries) valid(start, end, matchEnd int, boundary catalog.Boundary) bool {
	text := b.text
	switch boundary {
	case catalog.BoundaryNone:
		return true
	case catalog.BoundaryWord:
		return !isWordRune(runeBefore(text, start)) && !isWordRune(runeAt(text, end))
	case catalog.BoundaryAddress:
		return !isWordRune(runeBefore(text, start))
	case catalog.BoundaryDigits:
		return !asciiDigit(runeBefore(text, start)) && !asciiDigit(runeAt(text, end))
	case catalog.BoundaryAlnum:
		return !asciiAlnum(runeBefore(text, start)) && !asciiAlnum(runeAt(text, end))
	case catalog.BoundaryPhone:
		return !phoneExtended(text, start, end)
	case catalog.BoundaryIP:
		return !ipExtendedRune(runeBefore(text, start)) && !ipExtendedRune(runeAt(text, end))
	case catalog.BoundaryIdentifier:
		return !identifierExtendedRune(runeBefore(text, start)) && !identifierExtendedRune(runeAt(text, end))
	case catalog.BoundaryCoordinate:
		before, after := runeBefore(text, start), runeAt(text, end)
		// A match that opens with punctuation, such as !3d, brings its own
		// delimiter. A sign belongs to the number it precedes.
		if isWordRune(before) && !opensWithDelimiter(runeAt(text, start)) || isWordRune(after) || isSign(before) {
			return false
		}
		// A match inside a version number or IPv4 suffix starts or ends
		// next to a digit and a decimal point.
		return !(before == '.' && asciiDigit(runeBefore(text, start-1))) && !(after == '.' && asciiDigit(runeAt(text, end+1)))
	case catalog.BoundaryAuthority:
		// A host:port starts a token: a path, a file name or a longer
		// colon-separated value does not end in one.
		before, after := runeBefore(text, start), runeAt(text, end)
		if isWordRune(before) || strings.ContainsRune(".-/\\:", before) || isWordRune(after) {
			return false
		}
		// A port is a whole number, not the integer part of a decimal.
		return !(after == '.' && asciiDigit(runeAt(text, end+1)))
	case catalog.BoundaryDNS:
		if dnsExtendedRune(runeBefore(text, start)) || identifierExtendedRune(runeAt(text, end)) {
			return false
		}
		// A final root/punctuation dot stays outside the finding, but a dot
		// extending the DNS token must not hide an alien suffix or empty label.
		return runeAt(text, end) != '.' || !dnsExtendedRune(runeAt(text, end+1))
	case catalog.BoundaryUserHost:
		return userHostBoundaryValid(text, start, matchEnd) && !b.insideURI(domain.ByteOffset(start))
	default:
		return false
	}
}

func (b *textBoundaries) insideURI(start domain.ByteOffset) bool {
	if !b.uriScanned {
		b.uriSegments = findURISegments(b.text, b.protected)
		b.uriScanned = true
	}
	index := sort.Search(len(b.uriSegments), func(i int) bool { return b.uriSegments[i].End > start })
	return index < len(b.uriSegments) && b.uriSegments[index].Start <= start
}

// A scheme can follow text punctuation such as the '=' in an assignment.
// Characters extending a host or path cannot start a separate scheme, such
// as the port separator in user@host:22 or a colon inside bracketed IPv6.
var uriSchemePrefix = regexp.MustCompile(`(?:^|[^\w+.\-@:/\[\]\\])[A-Za-z][A-Za-z0-9+.-]*:`)

// Search for a URI scheme, then walk its contiguous text segment. Resume the
// search after that segment so one lazy pass serves all shell declarations.
// Consume already-confirmed opaque spans whole so a second hook sees the same
// URI boundaries after the first hook inserted tokens in the URI.
func findURISegments(text string, protected []placeholder.Token) []domain.Span {
	var segments []domain.Span
	for search := 0; search < len(text); {
		match := uriSchemePrefix.FindStringIndex(text[search:])
		if match == nil {
			break
		}
		start, end := domain.ByteOffset(search+match[0]), domain.ByteOffset(search+match[1])
		for len(protected) > 0 && protected[0].Span.End <= end {
			protected = protected[1:]
		}
		for int(end) < len(text) {
			if len(protected) > 0 && protected[0].Span.Start == end {
				end = protected[0].Span.End
				protected = protected[1:]
				continue
			}
			r, width := utf8.DecodeRuneInString(text[end:])
			if pythonWhitespace(r) || strings.ContainsRune("<>\"\x60", r) {
				break
			}
			end += domain.ByteOffset(width)
		}
		segments = append(segments, domain.Span{Start: start, End: end})
		search = int(end)
	}
	return segments
}

func userHostBoundaryValid(text string, start, matchEnd int) bool {
	left := runeBefore(text, start)
	if dnsExtendedRune(left) || strings.ContainsRune("@%+:/\\?=&#>", left) {
		return false
	}
	right := runeAt(text, matchEnd)
	if right == '.' {
		// Treat a sentence-ending dot as punctuation only when what follows
		// cannot extend the same construct.
		right = runeAt(text, matchEnd+1)
	}
	return !dnsExtendedRune(right) && !strings.ContainsRune("@%+:/\\?=&#$<", right)
}

func isWordRune(r rune) bool {
	return r != 0 && (unicode.IsLetter(r) || unicode.IsNumber(r) || r == '_')
}

func ipExtendedRune(r rune) bool {
	return isWordRune(r) || r == '.'
}

func identifierExtendedRune(r rune) bool {
	return isWordRune(r) || unicode.IsMark(r) || r == '-'
}

func dnsExtendedRune(r rune) bool {
	return identifierExtendedRune(r) || r == '.'
}

func asciiDigit(r rune) bool { return r >= '0' && r <= '9' }

func asciiAlnum(r rune) bool {
	return asciiDigit(r) || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z'
}

func phoneExtended(text string, start, end int) bool {
	left := start - 1
	for left >= 0 && (text[left] == ' ' || text[left] == '-' || text[left] == '\t') {
		left--
	}
	if left >= 0 && text[left] >= '0' && text[left] <= '9' {
		return true
	}
	right := end
	for right < len(text) && (text[right] == ' ' || text[right] == '-' || text[right] == '\t') {
		right++
	}
	return right < len(text) && text[right] >= '0' && text[right] <= '9'
}

func banlistKeys(value string) (string, string) {
	lower := pythonLower(strings.TrimFunc(value, pythonWhitespace))
	normalized := strings.Map(func(r rune) rune {
		if pythonIsDigit(r) || r == '+' {
			return r
		}
		return -1
	}, lower)
	return lower, normalized
}

// banned compares the value with a banlist lowered at compile time.
func banned(value string, banlist []string) bool {
	if len(banlist) == 0 {
		return false
	}
	lower, normalized := banlistKeys(value)
	for _, entry := range banlist {
		if lower == entry || normalized != lower && normalized == entry {
			return true
		}
	}
	return false
}

func compileAllowlist(id domain.RuleID, expressions []string) ([]*regexp.Regexp, error) {
	allowlist := make([]*regexp.Regexp, 0, len(expressions))
	for _, expression := range expressions {
		allow, err := regexp.Compile(expression)
		if err != nil {
			return nil, configError(catalog.ConfigErrorInvalidRegex, id)
		}
		allowlist = append(allowlist, allow)
	}
	return allowlist, nil
}

func allowedValue(value string, allowlist []*regexp.Regexp, budget *domain.WorkBudget) (bool, error) {
	for _, allow := range allowlist {
		if err := budget.ChargeVerification(len(value), 1); err != nil {
			return false, err
		}
		if allow.MatchString(value) {
			return true, nil
		}
	}
	return false, nil
}

func dampened(text string, matchStart, matchEnd int, dampeners []string) bool {
	if len(dampeners) == 0 {
		return false
	}
	start := byteOffsetRunesBefore(text, matchStart, 100)
	end := byteOffsetRunesAfter(text, matchEnd, 100)
	window := text[start:end]
	sourceWindow := strings.Map(sourceDampenerFold, window)
	var lowercaseWindow string
	for _, dampener := range dampeners {
		comparison := sourceWindow
		if strings.IndexFunc(dampener, func(r rune) bool { return r > unicode.MaxASCII }) < 0 {
			dampener = strings.ToLower(dampener)
		} else {
			// The pinned source markers are all ASCII. Keep the existing
			// full-lowercase behavior for non-ASCII configured markers.
			if lowercaseWindow == "" {
				lowercaseWindow = pythonLower(window)
			}
			comparison, dampener = lowercaseWindow, pythonLower(dampener)
		}
		if dampenerPresent(comparison, dampener) {
			return true
		}
	}
	return false
}

// sourceDampenerFold implements Python re.IGNORECASE for ASCII literals and
// ASCII guard classes, not str.lower or general Unicode regex equivalence.
// The four extra runes match ASCII letters without introducing extra runes.
func sourceDampenerFold(r rune) rune {
	switch r {
	case 'ſ':
		return 's'
	case 'K':
		return 'k'
	case 'İ', 'ı':
		return 'i'
	default:
		if r <= unicode.MaxASCII {
			return unicode.ToLower(r)
		}
		return r
	}
}

func byteOffsetRunesBefore(text string, offset, count int) int {
	for offset > 0 && count > 0 {
		_, size := utf8.DecodeLastRuneInString(text[:offset])
		offset -= size
		count--
	}
	return offset
}

func byteOffsetRunesAfter(text string, offset, count int) int {
	for offset < len(text) && count > 0 {
		_, size := utf8.DecodeRuneInString(text[offset:])
		offset += size
		count--
	}
	return offset
}

func dampenerPresent(lowered, dampener string) bool {
	for offset := 0; offset <= len(lowered)-len(dampener); {
		index := strings.Index(lowered[offset:], dampener)
		if index < 0 {
			return false
		}
		start := offset + index
		end := start + len(dampener)
		if !dampenerLeadingRune(runeBefore(lowered, start)) && !dampenerTrailingRune(runeAt(lowered, end)) {
			return true
		}
		offset = start + 1
	}
	return false
}

func dampenerLeadingRune(r rune) bool {
	return asciiAlnum(r) || r == '_' || r == '.' || r == '-' || r == '/'
}

func dampenerTrailingRune(r rune) bool {
	return asciiAlnum(r) || r == '_' || r == '.' || r == '-'
}

func isSign(r rune) bool { return r == '+' || r == '-' || r == '−' }

func opensWithDelimiter(r rune) bool { return r != 0 && !isWordRune(r) && !isSign(r) }

// numericRowContinues reports blank-separated numbers on either side.
func numericRowContinues(left, right string) bool {
	horizontal := func(r rune) bool { return r == '\t' || unicode.Is(unicode.Zs, r) }
	prefix := strings.TrimRightFunc(left, horizontal)
	if len(prefix) != len(left) && asciiDigit(runeBefore(prefix, len(prefix))) {
		return true
	}
	tail := strings.TrimLeftFunc(right, horizontal)
	if len(tail) == len(right) {
		return false
	}
	r, width := utf8.DecodeRuneInString(tail)
	if isSign(r) {
		r = runeAt(tail, width)
	}
	return asciiDigit(r)
}
