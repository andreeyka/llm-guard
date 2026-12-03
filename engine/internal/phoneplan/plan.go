// Package phoneplan validates and renders phone alias templates from rule data.
package phoneplan

import (
	_ "embed"
	"fmt"
	"regexp"
	"strings"
)

const Countries = "countries"
const DomesticCode = "domestic_code"

//go:embed defaults.txt
var defaults string

var codePattern = regexp.MustCompile(`^\+[1-9][0-9]{0,2}$`)
var nationalPattern = regexp.MustCompile(`^[0-9#]+$`)

type destination struct {
	code, national string
}

type Plan struct {
	destinations []destination
	domestic     string
	custom       bool
}

func Parse(params map[string]string) (Plan, string, error) {
	raw, custom := params[Countries]
	if !custom {
		raw = strings.TrimSpace(defaults)
	}
	p := Plan{domestic: params[DomesticCode], custom: custom}
	if p.domestic != "" && !codePattern.MatchString(p.domestic) {
		return Plan{}, DomesticCode, fmt.Errorf("expected an international calling code such as +7")
	}
	for item := range strings.SplitSeq(raw, ",") {
		code, national, _ := strings.Cut(strings.TrimSpace(item), ":")
		length := len(code) - 1 + len(national)
		if !codePattern.MatchString(code) || !nationalPattern.MatchString(national) || !strings.Contains(national, "#") || length < 8 || length > 15 {
			return Plan{}, Countries, fmt.Errorf("expected +code:national-template with # digits and 8 to 15 digits in total")
		}
		for _, d := range p.destinations {
			if strings.HasPrefix(code, d.code) || strings.HasPrefix(d.code, code) {
				return Plan{}, Countries, fmt.Errorf("calling codes must be distinct and unambiguous")
			}
		}
		p.destinations = append(p.destinations, destination{code, national})
	}
	if len(p.destinations) < 2 {
		return Plan{}, Countries, fmt.Errorf("at least two different calling codes are required")
	}
	return p, "", nil
}

func (p Plan) Render(original string, seed [32]byte) string {
	digits := strings.Map(func(c rune) rune {
		if c >= '0' && c <= '9' {
			return c
		}
		return -1
	}, original)
	if len(digits) < 5 {
		return ""
	}
	source := p.domestic
	switch {
	case strings.HasPrefix(strings.TrimSpace(original), "+"):
		source = "+" + digits
	case strings.HasPrefix(digits, "00"):
		source = "+" + digits[2:]
	case p.custom && source == "":
		// A custom destination may be in the same country as a local input.
		return ""
	}
	var eligible []destination
	for _, d := range p.destinations {
		if !strings.HasPrefix(source, d.code) {
			eligible = append(eligible, d)
		}
	}
	d := eligible[int(seed[0])%len(eligible)]
	var b strings.Builder
	b.WriteString(d.code)
	for i, c := range d.national {
		if c == '#' {
			b.WriteByte('0' + seed[1+i]%10)
		} else {
			b.WriteRune(c)
		}
	}
	return b.String()
}
