package detect

import "strings"

func shellFields(raw string) ([]fieldSpan, bool) {
	user, rest, ok := strings.Cut(raw, "@")
	if !ok {
		return nil, false
	}
	stop := strings.LastIndexAny(rest, "#$%")
	if stop < 0 {
		return nil, false
	}
	rest = strings.TrimRight(rest[:stop], " \t")
	cut := len(rest)
	for _, sep := range []string{":~", ":/"} {
		if i := strings.Index(rest, sep); i >= 0 {
			cut = min(cut, i)
		}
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
