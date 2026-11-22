package catalog

import (
	"llm-guard/internal/domain"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

type Capture string

const (
	CaptureMatch Capture = "$match" // The entire regular-expression match.
	CaptureValue Capture = "$value" // The normalized value, available to Hide.
)

// Layout chooses the value to validate and declares how to cover its bytes.
type FieldPolicy struct {
	Type  domain.EntityType `yaml:"type"`
	Allow []string          `yaml:"allow,omitempty"`
}
type Layout struct {
	Format         string                 `yaml:"format,omitempty"`
	Fields         map[string]FieldPolicy `yaml:"fields,omitempty"`
	FallbackType   domain.EntityType      `yaml:"fallback_type,omitempty"`
	Value          Capture                `yaml:"value"`
	FallbackValues []Capture              `yaml:"fallback_values,omitempty"`
	Parts          []LayoutPart           `yaml:"parts"`
	// OpaqueTokens requires literal separators between targets, whose raw
	// captures cannot consume any layout literal rune or '<' or '>'.
	OpaqueTokens bool `yaml:"opaque_tokens,omitempty"`
}

// LayoutPart declares exactly one hidden or literal part.
type KeepCapture struct {
	Capture Capture `yaml:"capture"`
	Chars   string  `yaml:"chars"`
}
type LayoutPart struct {
	Keep    *KeepCapture `yaml:"keep_capture,omitempty"`
	Hide    *Hide        `yaml:"hide,omitempty"`
	Literal *Literal     `yaml:"literal,omitempty"`
}

// Hide assigns a semantic type to one protected range.
type Hide struct {
	Capture Capture           `yaml:"capture"`
	Type    domain.EntityType `yaml:"type"`
}

// Literal is an exact, non-empty sequence of public bytes.
type Literal string

func (c Capture) valid(allowValue bool) bool {
	switch c {
	case CaptureMatch:
		return true
	case CaptureValue:
		return allowValue
	case "":
		return false
	}
	if number, ok := strings.CutPrefix(string(c), "$"); ok {
		index, err := strconv.Atoi(number)
		return err == nil && index >= 1 && index <= 99 && number == strconv.Itoa(index)
	}
	return strings.IndexFunc(string(c), func(r rune) bool {
		return r != '_' && !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9')
	}) == -1
}

func (l Layout) valid(category domain.Category) bool {
	if !l.Value.valid(false) || slices.ContainsFunc(l.FallbackValues, func(value Capture) bool { return !value.valid(false) }) {
		return false
	}
	if l.Format != "" {
		if len(l.Parts) != 0 || l.OpaqueTokens || len(l.FallbackValues) != 0 || len(l.Fields) == 0 {
			return false
		}
		if l.FallbackType != "" && l.FallbackType.Category() != category {
			return false
		}
		if !slices.Contains([]string{"bash_prompt", "host_port", "uri", "pg_dsn", "mysql_dsn", "name", "date", "cidr", "jws", "token_pair"}, l.Format) {
			return false
		}
		for role, f := range l.Fields {
			if !supportsField(l.Format, role) || f.Type.Validate() != nil {
				return false
			}
		}
		return true
	}
	if len(l.Fields) != 0 || l.FallbackType != "" {
		return false
	}
	if len(l.FallbackValues) > 0 && (len(l.Parts) != 1 || l.Parts[0].Hide == nil || l.Parts[0].Hide.Capture != CaptureValue) {
		return false
	}
	targets := 0
	for _, part := range l.Parts {
		switch {
		case part.Keep != nil:
			if part.Hide != nil || part.Literal != nil || !part.Keep.Capture.valid(false) || part.Keep.Chars == "" || strings.ContainsFunc(part.Keep.Chars, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsNumber(r) }) || l.OpaqueTokens {
				return false
			}
		case part.Literal != nil && part.Hide == nil && *part.Literal != "":
		case part.Literal == nil && part.Hide != nil && part.Hide.Capture.valid(true) &&
			part.Hide.Type.Category() == category:
			targets++
		default:
			return false
		}
	}
	return targets > 0 && (!l.OpaqueTokens || targets > 1)
}

// Field names are part of each grammar's contract. A typo must fail reload.
func supportsField(format, role string) bool {
	switch format {
	case "host_port":
		return role == "host" || role == "port"
	case "bash_prompt":
		return slices.Contains([]string{"user", "host", "port", "path_segment"}, role)
	case "pg_dsn":
		return slices.Contains([]string{"user", "password", "host", "port", "dbname"}, role)
	case "mysql_dsn", "uri":
		if key, ok := strings.CutPrefix(role, "query."); ok {
			return key != "" && !strings.ContainsFunc(key, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
		}
		return slices.Contains([]string{"user", "password", "host", "port", "dbname", "path_segment", "fragment"}, role)
	case "cidr":
		return role == "host" || role == "prefix"
	case "name", "date", "jws", "token_pair":
		return role == "part"
	default:
		return false
	}
}
