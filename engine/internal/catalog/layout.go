package catalog

import (
	"fmt"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"maps"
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
	Type  domain.EntityType `yaml:"type" json:"type"`
	Allow []string          `yaml:"allow,omitempty" json:"allow,omitempty"`
}
type Layout struct {
	Format         string                 `yaml:"format,omitempty" json:"format,omitempty"`
	Fields         map[string]FieldPolicy `yaml:"fields,omitempty" json:"fields,omitempty"`
	FallbackType   domain.EntityType      `yaml:"fallback_type,omitempty" json:"fallback_type,omitempty"`
	Value          Capture                `yaml:"value" json:"value"`
	FallbackValues []Capture              `yaml:"fallback_values,omitempty" json:"fallback_values,omitempty"`
	Parts          []LayoutPart           `yaml:"parts" json:"parts"`
	// OpaqueTokens requires literal separators between targets, whose raw
	// captures cannot consume any layout literal rune or '<' or '>'.
	OpaqueTokens bool `yaml:"opaque_tokens,omitempty" json:"opaque_tokens,omitempty"`
}

// LayoutPart declares exactly one hidden or literal part.
type KeepCapture struct {
	Capture Capture `yaml:"capture" json:"capture"`
	Chars   string  `yaml:"chars" json:"chars"`
}
type LayoutPart struct {
	Keep    *KeepCapture `yaml:"keep_capture,omitempty" json:"keep_capture,omitempty"`
	Hide    *Hide        `yaml:"hide,omitempty" json:"hide,omitempty"`
	Literal *Literal     `yaml:"literal,omitempty" json:"literal,omitempty"`
}

// Hide assigns a semantic type to one protected range.
type Hide struct {
	Capture Capture           `yaml:"capture" json:"capture"`
	Type    domain.EntityType `yaml:"type" json:"type"`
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

func (l Layout) valid(category domain.Category) bool { return l.problem(category) == "" }

// problem returns the path of the first invalid layout value, or "" when the layout is valid.
func (l Layout) problem(category domain.Category) string {
	if !l.Value.valid(false) {
		return "layout.value"
	}
	for i, value := range l.FallbackValues {
		if !value.valid(false) {
			return fmt.Sprintf("layout.fallback_values[%d]", i)
		}
	}
	if l.Format != "" {
		switch {
		case len(l.Parts) != 0:
			return "layout.parts"
		case l.OpaqueTokens:
			return "layout.opaque_tokens"
		case len(l.FallbackValues) != 0:
			return "layout.fallback_values"
		case len(l.Fields) == 0:
			return "layout.fields"
		case l.FallbackType != "" && l.FallbackType.Category() != category:
			return "layout.fallback_type"
		case !slices.Contains(LayoutFormats, l.Format):
			return "layout.format"
		}
		for _, role := range slices.Sorted(maps.Keys(l.Fields)) {
			if !supportsField(l.Format, role) || l.Fields[role].Type.Validate() != nil {
				return "layout.fields." + role
			}
		}
		return ""
	}
	if len(l.Fields) != 0 {
		return "layout.fields"
	}
	if l.FallbackType != "" {
		return "layout.fallback_type"
	}
	if len(l.FallbackValues) > 0 && (len(l.Parts) != 1 || l.Parts[0].Hide == nil || l.Parts[0].Hide.Capture != CaptureValue) {
		return "layout.fallback_values"
	}
	targets := 0
	for i, part := range l.Parts {
		at := fmt.Sprintf("layout.parts[%d]", i)
		switch {
		case part.Keep != nil:
			if part.Hide != nil || part.Literal != nil || !part.Keep.Capture.valid(false) || part.Keep.Chars == "" || strings.ContainsFunc(part.Keep.Chars, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsNumber(r) }) || l.OpaqueTokens {
				return at + ".keep_capture"
			}
		case part.Literal != nil && part.Hide == nil && *part.Literal != "":
		case part.Literal == nil && part.Hide != nil && part.Hide.Capture.valid(true) &&
			part.Hide.Type.Category() == category:
			targets++
		case part.Literal == nil && part.Hide != nil && part.Hide.Capture.valid(true):
			return at + ".hide.type"
		case part.Literal == nil && part.Hide != nil:
			return at + ".hide.capture"
		default:
			return at
		}
	}
	if targets == 0 {
		return "layout.parts"
	}
	if l.OpaqueTokens && targets < 2 {
		return "layout.opaque_tokens"
	}
	return ""
}

// LayoutFormats lists the structured grammars a layout may name instead of parts.
var LayoutFormats = []string{"bash_prompt", "host_port", "uri", "pg_dsn", "mysql_dsn", "name", "date", "cidr", "jws", "token_pair"}

// LayoutFormatFields lists the field roles each grammar accepts. "query.*" stands for any query key.
var LayoutFormatFields = map[string][]string{
	"host_port":   {"host", "port"},
	"bash_prompt": {"user", "host", "port", "path_segment"},
	"pg_dsn":      {"user", "password", "host", "port", "dbname"},
	"mysql_dsn":   {"user", "password", "host", "port", "dbname", "path_segment", "fragment", "query.*"},
	"uri":         {"user", "password", "host", "port", "dbname", "path_segment", "fragment", "map_point", "query.*"},
	"cidr":        {"host", "prefix"},
	"name":        {"part"}, "date": {"part"}, "jws": {"part"}, "token_pair": {"part"},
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
		// A uri also names the point of a map link, which a rule may hide on
		// its own; without the role the point stays part of its component.
		return slices.Contains([]string{"user", "password", "host", "port", "dbname", "path_segment", "fragment"}, role) || format == "uri" && role == "map_point"
	case "cidr":
		return role == "host" || role == "prefix"
	case "name", "date", "jws", "token_pair":
		return role == "part"
	default:
		return false
	}
}
