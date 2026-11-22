package detect

import (
	"net/netip"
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
	if layout.Format == "host_port" && looksLikeFilePosition(raw, text[:value.Start]) {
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
	for _, part := range parts {
		span := domain.Span{Start: value.Start + domain.ByteOffset(part.start), End: value.Start + domain.ByteOffset(part.end)}
		policy, hide := layout.Fields[part.name]
		original := raw[part.start:part.end]
		if !hide || slices.Contains(policy.Allow, original) {
			if strings.HasPrefix(part.name, "query.") {
				group.open = append(group.open, span)
			}
			continue
		}
		kind := policy.Type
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
