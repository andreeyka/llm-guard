// Package placeholder implements the Go and Python placeholder grammars.
package placeholder

import (
	"encoding/base64"
	"math"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

const (
	ownIDBytes      = 6
	readableIDWidth = ownIDBytes * 4 / 3
	compactIDWidth  = 8 // Old typed and tilde envelopes.
	readableStart   = "[dlp:"
	legacyIDWidth   = 32
	wideIDWidth     = 22
	legacyIDPattern = `[0-9A-F]{32}`
	// The last sextet contains two data bits and four zero padding bits.
	wideIDPattern    = `[A-Za-z0-9_-]{21}[AQgw]`
	ownEnvelopeStart = "<" + string(domain.NamespaceGo) + "_"
	maxTypeLabel     = len(domain.EntityTypeBusinessRegistrationID)

	// MaxOwnTokenBytes covers every supported Go format, including stored tokens.
	MaxOwnTokenBytes = len(ownEnvelopeStart) + max(len(domain.CategorySecrets)+legacyIDWidth, maxTypeLabel+max(wideIDWidth, compactIDWidth)) + len("_>")
	maxTokenBytes    = max(MaxOwnTokenBytes, len("<GDLP_PROMPT_INJECTION_ABCDEF012345_9999999999999999999>"))
)

var mintCategories = [...]domain.Category{domain.CategoryPII, domain.CategorySecrets}

type ownFormat struct {
	prefix string
	width  int
	fill   string
}

var envelope, ownFormats = compileEnvelope()

// anchoredEnvelope matches the grammar at the start of its input only. The
// captures keep their numbers: the wrapper group does not capture.
var anchoredEnvelope = regexp.MustCompile(`\A(?:` + envelope.String() + `)`)

// envelopeStarts are the bytes every envelope begins with. The grammar is an
// alternation without a common literal prefix, so the regexp package cannot
// skip ahead on its own and would run its slowest engine over every byte.
const envelopeStarts = "<~["

func wireLabel(entity domain.EntityType) string {
	return strings.ToUpper(string(entity))
}

func compileEnvelope() (*regexp.Regexp, []ownFormat) {
	entities := domain.EntityTypes()
	formats := make([]ownFormat, 0, 3*len(entities)+len(mintCategories))
	legacyLabels := make([]string, 0, len(mintCategories))
	for _, category := range mintCategories {
		label := string(category)
		legacyLabels = append(legacyLabels, label)
		formats = append(formats, ownFormat{ownEnvelopeStart + label + "_", legacyIDWidth, "0"})
	}
	typedLabels := make([]string, 0, len(entities))
	readableLabels := make([]string, 0, len(entities))
	for _, entity := range entities {
		readable := entityNames[entity].label
		if readable == "" || len(readableStart)+len(readable)+len(":]")+readableIDWidth > MaxOwnTokenBytes {
			panic("missing or oversized placeholder type name")
		}
		readableLabels = append(readableLabels, regexp.QuoteMeta(readable))
		formats = append(formats, ownFormat{readableStart + readable + ":", readableIDWidth, "A"})

		label := wireLabel(entity)
		if len(label) > maxTypeLabel {
			panic("placeholder entity type exceeds wire bound")
		}
		typedLabels = append(typedLabels, regexp.QuoteMeta(label))
		prefix := ownEnvelopeStart + label + "_"
		formats = append(formats, ownFormat{prefix, compactIDWidth, "A"}, ownFormat{prefix, wideIDWidth, "A"})
	}
	compactIDPattern := `[A-Za-z0-9_-]{` + strconv.Itoa(compactIDWidth) + `}`
	expression := ownEnvelopeStart + "(?:(" + strings.Join(legacyLabels, "|") + ")_(" + legacyIDPattern +
		")|(" + strings.Join(typedLabels, "|") + ")_(" + compactIDPattern + "|" + wideIDPattern +
		"))>|<GDLP_(PII|SECRETS|PROMPT_INJECTION|OUTPUT_POLICY)_([0-9A-F]{12}(?:_[1-9][0-9]{0,18})?)>"
	expression += `|~g([A-Za-z])(` + compactIDPattern + `)~`
	expression += "|" + regexp.QuoteMeta(readableStart) + "(" + strings.Join(readableLabels, "|") + "):([A-Za-z0-9_-]{" + strconv.Itoa(readableIDWidth) + `})\]`
	return regexp.MustCompile(expression), formats
}

// EnvelopeSyntax returns the canonical grammar without the codec's captures.
// The caller may embed it in a larger expression without changing capture IDs.
func EnvelopeSyntax() (*syntax.Regexp, error) {
	expr, err := syntax.Parse(envelope.String(), syntax.Perl)
	if err != nil {
		return nil, err
	}
	return withoutCaptures(expr), nil
}

func withoutCaptures(expr *syntax.Regexp) *syntax.Regexp {
	if expr.Op == syntax.OpCapture {
		return withoutCaptures(expr.Sub[0])
	}
	for i, sub := range expr.Sub {
		expr.Sub[i] = withoutCaptures(sub)
	}
	return expr
}

// Token identifies an opaque envelope and its half-open source byte interval.
type Token struct {
	Namespace domain.Namespace
	Category  domain.Category
	Type      domain.EntityType // Present only in typed Go tokens.
	Span      domain.Span
	ID        string
}

// Parse requires exactly one complete token, with no surrounding text.
func Parse(text string) (Token, bool) {
	if len(text) > maxTokenBytes {
		return Token{}, false
	}
	token, ok := ParsePrefix(text)
	if !ok || int(token.Span.End) != len(text) {
		return Token{}, false
	}
	return token, true
}

// ParsePrefix reports a complete token at the beginning of text and its byte
// span. A bounded scan also permits callers to parse structural text after it.
func ParsePrefix(text string) (Token, bool) {
	match := envelope.FindStringSubmatchIndex(text[:min(len(text), maxTokenBytes)])
	if match == nil || match[0] != 0 {
		return Token{}, false
	}
	return tokenAt(text, match), true
}

// Scan returns only strict envelopes, preserving foreign identity and byte spans.
// The RE2 matcher is linear in input size; each individual match is bounded.
func Scan(text string) []Token {
	matches := findEnvelopes(text, -1, func(int) bool { return true })
	var tokens []Token
	for _, match := range matches {
		tokens = append(tokens, tokenAt(text, match))
	}
	return tokens
}

// ScanBounded preserves Scan's grammar and original offsets, but returns no
// tokens and a typed error on overflow. It materializes at most limit+1 matches;
// zero is a valid remaining allowance, not an instruction to disable the cap.
func ScanBounded(text string, limit int) ([]Token, error) {
	return scanBounded(text, limit, func(int) bool { return true })
}

// scanChunk is how many read bytes ScanMetered collects before it charges
// them: the scan stops at most one chunk and one window past the budget.
const scanChunk = 4 << 10

// ScanMetered is ScanBounded that charges the budget for every byte it
// reads, the start-byte search and each window the grammar is tried on, as
// it reads them. When the budget runs out it returns the budget error and
// no tokens.
func ScanMetered(text string, limit int, budget *domain.WorkBudget) ([]Token, error) {
	pending, failed := 0, error(nil)
	spend := func(n int) bool {
		if pending += n; pending >= scanChunk {
			failed, pending = budget.ChargeScanBytes(pending), 0
		}
		return failed == nil
	}
	tokens, err := scanBounded(text, limit, spend)
	if failed == nil && pending > 0 {
		failed = budget.ChargeScanBytes(pending)
	}
	if failed != nil {
		return nil, failed
	}
	return tokens, err
}

func scanBounded(text string, limit int, spend func(int) bool) ([]Token, error) {
	if limit < 0 || limit == math.MaxInt {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	matches := findEnvelopes(text, limit+1, spend)
	if len(matches) > limit {
		return nil, &domain.Error{Code: domain.ErrorCodeWorkBudgetExceeded}
	}
	tokens := make([]Token, 0, len(matches))
	for _, match := range matches {
		tokens = append(tokens, tokenAt(text, match))
	}
	return tokens, nil
}

// findEnvelopes returns what envelope.FindAllStringSubmatchIndex would. It
// tries the grammar only where a start byte stands, on a window as long as
// the longest token: a match is bounded, ASCII and has no context assertions,
// so the leftmost window match is the leftmost match in the whole text.
// spend receives every byte read, a window whole; the search stops when it
// returns false.
func findEnvelopes(text string, limit int, spend func(int) bool) [][]int {
	var matches [][]int
	for pos := 0; pos < len(text) && len(matches) != limit; {
		next := strings.IndexAny(text[pos:], envelopeStarts)
		if next < 0 {
			spend(len(text) - pos)
			break
		}
		pos += next
		end := min(len(text), pos+maxTokenBytes)
		if !spend(next + end - pos) {
			return nil
		}
		match := anchoredEnvelope.FindStringSubmatchIndex(text[pos:end])
		if match == nil {
			pos++
			continue
		}
		for i, index := range match {
			if index >= 0 {
				match[i] = index + pos
			}
		}
		matches = append(matches, match)
		pos = match[1]
	}
	return matches
}

// IncompleteOwnSuffix returns the byte start of the only suffix that could
// become a canonical Go token on more input, or len(text) when none exists.
// It examines at most MaxOwnTokenBytes-1 bytes; foreign/malformed envelopes
// are never retained. Partial IDs are completed and checked by Parse, so this
// is a continuation of the codec grammar, not another token scanner.
func IncompleteOwnSuffix(text string) domain.ByteOffset {
	window := max(0, len(text)-(MaxOwnTokenBytes-1))
	last := strings.LastIndexAny(text[window:], "<~[")
	if last < 0 {
		return domain.ByteOffset(len(text))
	}
	start := window + last
	suffix := text[start:]
	if suffix[0] == '~' {
		// A closing delimiter belongs to the completed token, even at a chunk edge.
		if start >= 11 {
			if _, ok := Parse(text[start-11 : start+1]); ok {
				return domain.ByteOffset(len(text))
			}
		}
		if suffix == "~" || suffix == "~g" {
			return domain.ByteOffset(start)
		}
		if strings.HasPrefix(suffix, "~g") && len(suffix) <= 11 {
			completed := suffix + strings.Repeat("A", 11-len(suffix)) + "~"
			if _, ok := Parse(completed); ok {
				return domain.ByteOffset(start)
			}
		}
		return domain.ByteOffset(len(text))
	}
	closing := ">"
	if suffix[0] == '[' {
		closing = "]"
	}
	for _, format := range ownFormats {
		if strings.HasPrefix(format.prefix, suffix) {
			return domain.ByteOffset(start)
		}
		if id, ok := strings.CutPrefix(suffix, format.prefix); ok && len(id) <= format.width {
			completed := suffix + strings.Repeat(format.fill, format.width-len(id)) + closing
			if _, ok := Parse(completed); ok {
				return domain.ByteOffset(start)
			}
		}
	}
	return domain.ByteOffset(len(text))
}

func tokenAt(text string, match []int) Token {
	const (
		legacyCategory = 1 + iota
		legacyID
		typedEntity
		typedID
		foreignCategory
		foreignID
		tildeCode
		tildeID
		readableLabel
		readableID
	)
	group := func(n int) string { return text[match[2*n]:match[2*n+1]] }
	token := Token{
		Namespace: domain.NamespaceGo,
		Span:      domain.Span{Start: domain.ByteOffset(match[0]), End: domain.ByteOffset(match[1])},
	}
	switch {
	case match[2*readableLabel] >= 0:
		token.Type = labelTypes[group(readableLabel)]
		token.Category = token.Type.Category()
		token.ID = group(readableID)
	case match[2*tildeCode] >= 0:
		token.Type = codeTypes[group(tildeCode)]
		token.Category = token.Type.Category()
		token.ID = group(tildeID)
	case match[2*legacyCategory] >= 0:
		token.Category = domain.Category(group(legacyCategory))
		token.ID = group(legacyID)
	case match[2*typedEntity] >= 0:
		token.Type = domain.EntityType(strings.ToLower(group(typedEntity)))
		token.Category = token.Type.Category()
		token.ID = group(typedID)
	default:
		token.Namespace = domain.NamespacePython
		token.Category = domain.Category(group(foreignCategory))
		token.ID = group(foreignID)
	}
	return token
}

// Format emits the semantic label and the first 48 HMAC bits as Base64URL.
func Format(category domain.Category, entity domain.EntityType, digest [32]byte) (domain.Placeholder, error) {
	if err := validateMintCategory(category); err != nil {
		return "", err
	}
	if err := entity.Validate(); err != nil {
		return "", err
	}
	if category != entity.Category() {
		return "", &domain.Error{Code: domain.ErrorCodeInvalidCategory}
	}
	id := base64.RawURLEncoding.EncodeToString(digest[:ownIDBytes])
	return domain.Placeholder(readableStart + entityNames[entity].label + ":" + id + "]"), nil
}

func validateMintCategory(category domain.Category) error {
	for _, allowed := range mintCategories {
		if category == allowed {
			return nil
		}
	}
	return &domain.Error{Code: domain.ErrorCodeInvalidCategory}
}
