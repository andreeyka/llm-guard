package detect

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"llm-guard/internal/domain"
	"llm-guard/internal/placeholder"
)

type fieldSpan struct {
	name       string
	start, end int
}
type fields []fieldSpan

func (f *fields) add(name string, a, b int) {
	if b > a {
		*f = append(*f, fieldSpan{name, a, b})
	}
}
func (f *fields) segments(name, raw string, base int, sep func(rune) bool) {
	start := 0
	for i, r := range raw {
		if sep(r) {
			f.add(name, base+start, base+i)
			start = i + len(string(r))
		}
	}
	f.add(name, base+start, base+len(raw))
}
func splitStructured(format, raw string) ([]fieldSpan, bool) {
	var f fields
	switch format {
	case "host_port":
		if !f.authority(raw, 0, true) {
			return nil, false
		}
	case "bash_prompt":
		return shellFields(raw)
	case "uri":
		return uriFields(raw)
	case "pg_dsn":
		return pgFields(raw)
	case "mysql_dsn":
		return mysqlFields(raw)
	case "name":
		f.segments("part", raw, 0, func(r rune) bool { return unicode.IsSpace(r) || r == '.' })
	case "date":
		f.segments("part", raw, 0, func(r rune) bool { return strings.ContainsRune("/.-", r) })
	case "jws", "token_pair":
		if format == "jws" {
			pieces := strings.Split(raw, ".")
			if len(pieces) != 3 {
				return nil, false
			}
			for _, piece := range pieces {
				if piece == "" || strings.ContainsFunc(piece, func(r rune) bool {
					return !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_')
				}) {
					return nil, false
				}
			}
		}
		ch := '.'
		if format == "token_pair" {
			ch = ':'
		}
		f.segments("part", raw, 0, func(r rune) bool { return r == ch })
	case "cidr":
		a, b, ok := strings.Cut(raw, "/")
		if !ok {
			return nil, false
		}
		if _, e := netip.ParsePrefix(raw); e != nil {
			return nil, false
		}
		f.add("host", 0, len(a))
		f.add("prefix", len(a)+1, len(a)+1+len(b))
	default:
		return nil, false
	}
	return f, true
}
func (r *compiledRule) addStructured(text string, value domain.Span, all []candidate, opaque []placeholder.Token, budget *domain.WorkBudget) ([]candidate, error) {
	layout := r.layout.structured
	raw := text[value.Start:value.End]
	parts, ok := splitStructured(layout.Format, raw)
	if layout.Format == "host_port" && (looksLikeFilePosition(raw, text[:value.Start]) || timeAsHostPort.MatchString(raw) || coordinateAsHostPort(raw, text[value.End:])) {
		ok = false
	}
	prototype := candidate{order: r.order, specificity: r.rule.Specificity, finding: domain.Finding{RuleID: r.rule.ID, Action: domain.Enforce}}
	if !ok {
		if layout.FallbackType == "" {
			return all, nil
		}
		prototype.finding.Type = layout.FallbackType
		prototype.finding.Category = layout.FallbackType.Category()
		prototype.finding.Span = value
		return appendUnprotected(all, prototype, opaque, budget)
	}
	if err := budget.ChargeCandidates(len(parts) + 1); err != nil {
		return nil, err
	}
	group := &componentGroup{span: value, order: r.order}
	prototype.group = group
	// Retain the geometry even when every field is already masked or allowed.
	all = append(all, candidate{group: group})
	previousKey := -1
	for _, part := range parts {
		lastKey := previousKey
		previousKey = -1
		span := domain.Span{Start: value.Start + domain.ByteOffset(part.start), End: value.Start + domain.ByteOffset(part.end)}
		policy, hide := layout.Fields[part.name]
		original := raw[part.start:part.end]
		if !hide || slices.Contains(policy.Allow, original) {
			if strings.HasPrefix(part.name, "query.") {
				group.open = append(group.open, span)
				previousKey = group.openMapQuery(raw, value.Start, part, lastKey)
			}
			continue
		}
		kind := policy.Type
		if layout.Format == "uri" {
			if start, end, ok := mapPointSpan(part.name, original); ok {
				span.End = span.Start + domain.ByteOffset(end)
				span.Start += domain.ByteOffset(start)
				group.open = append(group.open, span)
				kind = domain.EntityTypeCoordinates
			}
		}
		if part.name == "host" {
			if _, err := netip.ParseAddr(original); err == nil {
				kind = domain.EntityTypeIPAddress
			}
		}
		prototype.finding.Span = span
		prototype.finding.Type = kind
		prototype.finding.Category = kind.Category()
		var err error
		all, err = appendUnprotected(all, prototype, opaque, budget)
		if err != nil {
			return nil, err
		}
	}
	return all, nil
}

// Offset labels and the date/hour portion of an ISO timestamp both resemble
// host:port pairs; keep their complete time representation available to rules.
var timeAsHostPort = regexp.MustCompile(`(?i)^(?:(?:UTC|GMT)-[0-9]{1,2}|[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}):[0-9]{2}$`)

func looksLikeFilePosition(raw, prefix string) bool {
	if len(prefix) > 0 && strings.ContainsRune("/:\\._-", rune(prefix[len(prefix)-1])) {
		return true
	}
	host, _, _ := strings.Cut(raw, ":")
	dot := strings.LastIndexByte(host, '.')
	if dot < 0 {
		return false
	}
	return slices.Contains([]string{"go", "py", "rs", "ts", "tsx", "js", "jsx", "c", "h", "cpp", "java", "rb", "sh", "md", "yaml", "yml", "json"}, host[dot+1:])
}

// geo:55,37 and GPS:55,37 contain a point, despite the host:port-like prefix.
func coordinateAsHostPort(raw, suffix string) bool {
	if len(suffix) == 0 {
		return false
	}
	label, lat, _ := strings.Cut(raw, ":")
	pattern := plainPairPrefix
	switch strings.ToLower(label) {
	case "geo":
		pattern = mapPairPrefix
	case "gps", "coords", "coordinates", "latlon":
	default:
		return false
	}
	possible := lat + suffix[:min(len(suffix), 320)]
	point := pattern.FindString(possible)
	if point == "" || isWordRune(runeAt(possible, len(point))) {
		return false
	}
	return coordinatePair(point)
}

func mapAxisQuery(name string) (string, bool) {
	key, ok := strings.CutPrefix(name, "query.")
	if !ok {
		return "", false
	}
	switch strings.ToLower(key) {
	case "lat", "lon", "mlat", "mlon", "latitude", "longitude", "lng", "long", "ll", "sll":
		return key, true
	}
	return "", false
}

// Keep public zoom and syntax only on a complete, validated map segment.
func mapPointSpan(role, raw string) (int, int, bool) {
	var indices []int
	switch {
	case role == "path_segment" && strings.HasPrefix(raw, "!3d") && coordinatePair(raw):
		return 0, len(raw), true
	case role == "path_segment" && strings.HasPrefix(raw, "@"):
		indices = mapPath.FindStringSubmatchIndex(raw)
	case role == "fragment" && strings.HasPrefix(raw, "map="):
		indices = mapFragment.FindStringSubmatchIndex(raw)
	}
	if indices == nil || !coordinatePair(raw[indices[2]:indices[3]]) {
		return 0, 0, false
	}
	return indices[2], indices[3], true
}

// A pair of adjacent, unprotected query fields may carry its axis labels
// between the numbers. Reopen that geometry only for a complete coordinate
// expression and never across a protected query field.
func (g *componentGroup) openMapQuery(raw string, base domain.ByteOffset, part fieldSpan, previous int) int {
	key, ok := mapAxisQuery(part.name)
	if !ok {
		return -1
	}
	start := part.start - len(key) - 1
	if start < 0 || raw[start:part.start-1] != key {
		return -1
	}
	if strings.EqualFold(key, "ll") || strings.EqualFold(key, "sll") {
		previous = start
	}
	if previous >= 0 && coordinatePair(raw[previous:part.end]) {
		g.open = append(g.open, domain.Span{Start: base + domain.ByteOffset(previous), End: base + domain.ByteOffset(part.end)})
	}
	return start
}
