package payload

import (
	"regexp"
	"unicode"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// AliasMatcher indexes only forms issued in this turn's snapshot. Once built,
// it can be reused for every response field and every streaming text channel.
type AliasMatcher struct {
	root    aliasNode
	longest int
}

type aliasNode struct {
	children map[byte]*aliasNode
	kind     domain.EntityType
}

func NewAliasMatcher(forms map[domain.Placeholder]domain.EntityType) *AliasMatcher {
	if len(forms) == 0 {
		return nil
	}
	m := &AliasMatcher{}
	for form, kind := range forms {
		if form == "" {
			continue
		}
		m.longest = max(m.longest, len(form))
		node := &m.root
		for i := 0; i < len(form); i++ {
			if node.children == nil {
				node.children = make(map[byte]*aliasNode)
			}
			if node.children[form[i]] == nil {
				node.children[form[i]] = &aliasNode{}
			}
			node = node.children[form[i]]
		}
		node.kind = kind
	}
	return m
}

func ResolverAliases(r Resolver) *AliasMatcher {
	if source, ok := r.(interface {
		AliasForms() map[domain.Placeholder]domain.EntityType
	}); ok {
		return NewAliasMatcher(source.AliasForms())
	}
	return nil
}

func wordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsNumber(r) || unicode.IsMark(r) || r == '_'
}

func dotted(kind domain.EntityType) bool {
	return kind == domain.EntityTypeDomainName || kind == domain.EntityTypeUsername || kind == domain.EntityTypeEmailLocalPart || kind == domain.EntityTypeCoordinates
}

func separated(kind domain.EntityType, near, far rune) bool {
	if (kind == domain.EntityTypeEmailLocalPart || kind == domain.EntityTypeUsername) && (near == '+' || near == '%') {
		return false
	}
	if wordRune(near) || near == '-' {
		return false
	}
	return !(near == '.' && dotted(kind) && (wordRune(far) || far == '-'))
}

// Keep at most one ISO clock before a signed timezone alias. Two adjacent
// runes are sufficient for all other boundaries.
const aliasContextBytes = 40

var isoClock = regexp.MustCompile(`(?:^|[^0-9])[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt ][0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{1,9})?)?$`)

func StreamAliasTail(before, text string) string {
	if len(text) >= aliasContextBytes {
		return text[len(text)-aliasContextBytes:]
	}
	s := before + text
	return s[max(0, len(s)-aliasContextBytes):]
}

func aliasLeft(kind domain.EntityType, before, s string, first byte) bool {
	// Google Maps data records use ! as their own separator, including
	// after numeric metadata such as !4m2!3d...!4d....
	if kind == domain.EntityTypeCoordinates && first == '!' {
		return true
	}
	prev := s
	if len(s) < aliasContextBytes && before != "" {
		prev = StreamAliasTail(before, s)
	}
	near, n := utf8.DecodeLastRuneInString(prev)
	if kind == domain.EntityTypeTimezone && (first == '+' || first == '-') && near >= '0' && near <= '9' {
		return isoClock.MatchString(prev[max(0, len(prev)-aliasContextBytes):])
	}
	if kind == domain.EntityTypeTimezone && near == '/' {
		return false
	}
	far, _ := utf8.DecodeLastRuneInString(prev[:len(prev)-n])
	return separated(kind, near, far)
}

func aliasRight(kind domain.EntityType, s string) bool {
	near, n := utf8.DecodeRuneInString(s)
	far, _ := utf8.DecodeRuneInString(s[n:])
	if kind == domain.EntityTypeTimezone {
		if near == '/' || near == '+' || (near == ':' && far >= '0' && far <= '9') {
			return false
		}
	}
	return separated(kind, near, far)
}

// Spans finds whole, longest issued forms. before is the tail already emitted
// on the same SSE lane; it never contributes bytes to a returned span.
func (m *AliasMatcher) Spans(text, before string, limit int) ([]domain.Span, error) {
	if m == nil {
		return nil, nil
	}
	var out []domain.Span
	for i := 0; i < len(text); i++ {
		node := m.root.children[text[i]]
		end := i
		for j := i + 1; node != nil; j++ {
			if node.kind != "" && aliasLeft(node.kind, before, text[:i], text[i]) && aliasRight(node.kind, text[j:]) {
				end = j
			}
			if j == len(text) {
				break
			}
			node = node.children[text[j]]
		}
		if end > i {
			if len(out) >= limit {
				return nil, &domain.Error{Code: domain.ErrorCodeWorkBudgetExceeded}
			}
			out = append(out, domain.Span{Start: domain.ByteOffset(i), End: domain.ByteOffset(end)})
			i = end - 1
		}
	}
	return out, nil
}

// PendingStart also retains a complete word until the next rune confirms its
// boundary. A trailing dot on a host may be prose punctuation or another label.
func (m *AliasMatcher) PendingStart(s string) int {
	if m == nil {
		return len(s)
	}
	for i := max(0, len(s)-m.longest-1); i < len(s); i++ {
		node := &m.root
		for j := i; j < len(s); j++ {
			if j+1 == len(s) && (s[j] == '.' && dotted(node.kind) || s[j] == ':' && node.kind == domain.EntityTypeTimezone) {
				return i
			}
			node = node.children[s[j]]
			if node == nil {
				break
			}
			if j+1 == len(s) {
				return i
			}
		}
	}
	return len(s)
}
