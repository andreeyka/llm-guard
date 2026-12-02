package detect

import (
	"net/netip"
	"slices"
	"strings"
	"unicode"

	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/placeholder"
)

// fieldSpan is one component of a structured value. label is where the
// component begins with its label, such as the key of a query parameter.
type fieldSpan struct {
	name              string
	label, start, end int
}
type fields []fieldSpan

func (f *fields) add(name string, a, b int) { f.addLabeled(name, a, a, b) }

func (f *fields) addLabeled(name string, label, a, b int) {
	if b > a {
		*f = append(*f, fieldSpan{name, label, a, b})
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

// splitStructured parses raw with the grammar a layout names. A grammar emits
// an optional finer role, such as the map_point of a uri, only when the layout
// declares it; otherwise those bytes stay part of the enclosing component.
func splitStructured(layout catalog.Layout, raw string) ([]fieldSpan, bool) {
	var f fields
	format := layout.Format
	switch format {
	case "host_port":
		if !f.authority(raw, 0, true) {
			return nil, false
		}
	case "bash_prompt":
		return shellFields(raw)
	case "uri":
		_, mapPoints := layout.Fields["map_point"]
		return uriFields(raw, mapPoints)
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
	parts, ok := splitStructured(layout, raw)
	prototype := candidate{rank: r.rank, specificity: r.rule.Specificity, finding: domain.Finding{RuleID: r.rule.ID, Action: domain.Enforce}}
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
	group := &componentGroup{span: value, rank: r.rank, rule: r.rule.ID}
	prototype.group = group
	// Retain the geometry even when every field is already masked or allowed.
	all = append(all, candidate{group: group})
	at := func(offset int) domain.ByteOffset { return value.Start + domain.ByteOffset(offset) }
	for _, part := range parts {
		policy, hide := layout.Fields[part.name]
		original := raw[part.start:part.end]
		if !hide || slices.Contains(policy.Allow, original) {
			group.leaveOpen(domain.Span{Start: at(part.label), End: at(part.end)})
			continue
		}
		span := domain.Span{Start: at(part.start), End: at(part.end)}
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
