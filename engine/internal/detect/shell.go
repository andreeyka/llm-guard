package detect

import (
	"github.com/andreeyka/llm-guard/engine/internal/placeholder"
	"strings"
)

func shellFields(raw string) ([]fieldSpan, bool) {
	user, rest, ok := strings.Cut(raw, "@")
	if !ok {
		return nil, false
	}
	if strings.HasPrefix(user, "[") || strings.HasPrefix(user, "~") {
		if _, ok := placeholder.Parse(user); !ok {
			return nil, false
		}
	}
	stop := strings.LastIndexAny(rest, "#$%")
	if stop < 0 {
		return nil, false
	}
	rest = strings.TrimRight(rest[:stop], " \t")
	cut := len(rest)
	for i := 0; i+1 < len(rest); i++ {
		if rest[i] != ':' || (rest[i+1] != '/' && rest[i+1] != '~') {
			continue
		}
		// A legacy marker can start with ~ immediately after the port colon.
		if token, ok := placeholder.ParsePrefix(rest[i+1:]); ok {
			i += int(token.Span.End)
			continue
		}
		cut = i
		break
	}
	var f fields
	f.add("user", 0, len(user))
	base := len(user) + 1
	if !f.authority(rest[:cut], base, false) {
		return nil, false
	}
	if cut < len(rest) {
		pos := cut + 1
		if rest[pos] == '~' {
			pos++
		}
		f.segments("path_segment", rest[pos:], base+pos, func(r rune) bool { return r == '/' })
	}
	return f, true
}
