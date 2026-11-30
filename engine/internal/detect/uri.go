package detect

import (
	"github.com/andreeyka/llm-guard/engine/internal/placeholder"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

func (f *fields) authority(raw string, base int, requirePort bool) bool {
	host := raw
	begin := 0
	end := len(raw)
	if token, ok := placeholder.ParsePrefix(raw); ok {
		end = int(token.Span.End)
		host = raw[:end]
	} else if strings.HasPrefix(raw, "[") {
		begin = 1
		close := strings.IndexByte(raw, ']')
		if token, ok := placeholder.ParsePrefix(raw[begin:]); ok {
			close = begin + int(token.Span.End)
			if close >= len(raw) || raw[close] != ']' {
				return false
			}
		} else if close < 0 {
			return false
		} else if _, err := netip.ParseAddr(raw[begin:close]); err != nil {
			return false
		}
		host = raw[begin:close]
		end = close + 1
	} else if i := strings.IndexByte(raw, ':'); i >= 0 {
		host = raw[:i]
		end = i
	}
	if host == "" {
		return false
	}
	if _, ok := placeholder.Parse(host); !ok && begin == 0 {
		if _, err := netip.ParseAddr(host); err != nil {
			if strings.Trim(host, "0123456789.") == "" {
				return false
			}
			for _, r := range host {
				if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_') {
					return false
				}
			}
		}
	}
	f.add("host", base+begin, base+begin+len(host))
	if end == len(raw) {
		return !requirePort
	}
	if raw[end] != ':' || !portText(raw[end+1:]) {
		return false
	}
	f.add("port", base+end+1, base+len(raw))
	return true
}
func portText(s string) bool {
	if _, ok := placeholder.Parse(s); ok {
		return true
	}
	if len(s) == 0 || len(s) > 5 || strings.Trim(s, "0123456789") != "" {
		return false
	}
	_, err := strconv.ParseUint(s, 10, 16)
	return err == nil
}

// uriFields splits a URI into its components. With mapPoints, the point of a
// map link gets its own map_point role; see mapPointIn.
func uriFields(raw string, mapPoints bool) ([]fieldSpan, bool) {
	scheme, _, ok := strings.Cut(raw, "://")
	if !ok {
		return nil, false
	}
	var f fields
	base := len(scheme) + 3
	end := len(raw)
	if i := strings.IndexAny(raw[base:], "/?#"); i >= 0 {
		end = base + i
	}
	auth := raw[base:end]
	if at := strings.LastIndexByte(auth, '@'); at >= 0 {
		f.credentials(auth[:at], base)
		base += at + 1
		auth = auth[at+1:]
	}
	for _, h := range strings.Split(auth, ",") {
		if !f.authority(h, base, false) {
			return nil, false
		}
		base += len(h) + 1
	}
	role := "path_segment"
	switch strings.ToLower(scheme) {
	case "postgres", "postgresql", "mysql", "mongodb", "mongodb+srv":
		role = "dbname"
	}
	f.pathQuery(raw, end, role, mapPoints && role == "path_segment")
	return f, true
}
func (f *fields) credentials(raw string, base int) {
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '[':
			// A username can contain a marker alongside literal text.
			if token, ok := placeholder.ParsePrefix(raw[i:]); ok {
				i += int(token.Span.End) - 1
			}
		case ':':
			f.add("user", base, base+i)
			f.add("password", base+i+1, base+len(raw))
			return
		}
	}
	f.add("user", base, base+len(raw))
}
func (f *fields) pathQuery(raw string, start int, role string, mapPoints bool) {
	end := len(raw)
	if i := strings.IndexByte(raw[start:], '#'); i >= 0 {
		end = start + i
	}
	pathEnd := end
	if i := strings.IndexByte(raw[start:end], '?'); i >= 0 {
		pathEnd = start + i
	}
	for segment := range strings.SplitSeq(raw[start:pathEnd], "/") {
		f.withMapPoint(role, segment, start, mapPoints)
		start += len(segment) + 1
	}
	if pathEnd < end {
		base := pathEnd + 1
		for _, q := range strings.Split(raw[base:end], "&") {
			name, _, ok := strings.Cut(q, "=")
			if ok {
				k, _ := url.QueryUnescape(name)
				f.addLabeled("query."+k, base, base+len(name)+1, base+len(q))
			}
			base += len(q) + 1
		}
	}
	if end < len(raw) {
		f.withMapPoint("fragment", raw[end+1:], end+1, mapPoints)
	}
}

// withMapPoint adds a path segment or a fragment, splitting off the point of
// a map link when the layout asks for it.
func (f *fields) withMapPoint(role, component string, base int, mapPoints bool) {
	point, ok := mapPoint{}, false
	if mapPoints {
		point, ok = mapPointIn(role, component)
	}
	if !ok {
		f.add(role, base, base+len(component))
		return
	}
	if !point.syntax {
		f.add(role, base, base+point.start)
	}
	f.add("map_point", base+point.start, base+point.end)
	if !point.syntax {
		f.add(role, base+point.end, base+len(component))
	}
}
