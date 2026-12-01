package detect

import (
	"fmt"
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/placeholder"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
)

// captureIndex identifies a regular-expression submatch or a normalized value.
type captureIndex int

const (
	wholeMatch      captureIndex = 0
	normalizedValue captureIndex = -1
	ambiguousName   captureIndex = -2
)

func (index captureIndex) span(match []int) domain.Span {
	offset := 2 * int(index)
	if offset < 0 || offset+1 >= len(match) || match[offset] < 0 || match[offset+1] < match[offset] {
		return domain.Span{}
	}
	return domain.Span{Start: domain.ByteOffset(match[offset]), End: domain.ByteOffset(match[offset+1])}
}

type compiledLayout struct {
	structured  catalog.Layout
	value       captureIndex
	fallback    []captureIndex
	parts       []compiledLayoutPart
	targetCount int
}

func (l compiledLayout) selectValue(match []int) domain.Span {
	span := l.value.span(match)
	for _, index := range l.fallback {
		if span.Start < span.End {
			break
		}
		span = index.span(match)
	}
	return span
}

type compiledLayoutPart struct {
	capture captureIndex
	entity  domain.EntityType
	literal catalog.Literal
	keep    string
}

func (part compiledLayoutPart) hiddenSpan(match []int, value domain.Span) domain.Span {
	if part.capture == normalizedValue {
		return value
	}
	return part.capture.span(match)
}

func compileLayout(id domain.RuleID, category domain.Category, definition catalog.Layout, pattern *regexp.Regexp) (compiledLayout, error) {
	captures := regexpCaptures(pattern)

	value, ok := captures[definition.Value]
	if ok && value != ambiguousName && definition.Format != "" {
		return compiledLayout{value: value, structured: definition}, nil
	}
	if !ok || value == ambiguousName {
		return compiledLayout{}, layoutError(id, "layout.value", "capture group is missing from the pattern or named twice")
	}
	if len(definition.Parts) == 0 {
		return compiledLayout{}, layoutError(id, "layout.parts", "")
	}
	layout := compiledLayout{value: value, parts: make([]compiledLayoutPart, 0, len(definition.Parts))}
	for i, name := range definition.FallbackValues {
		index, ok := captures[name]
		if !ok || index == ambiguousName {
			return compiledLayout{}, layoutError(id, fmt.Sprintf("layout.fallback_values[%d]", i), "capture group is missing from the pattern")
		}
		layout.fallback = append(layout.fallback, index)
	}
	targets := make(map[captureIndex]struct{}, len(definition.Parts))
	for i, part := range definition.Parts {
		at := fmt.Sprintf("layout.parts[%d]", i)
		switch {
		case part.Keep != nil:
			capture, ok := captures[part.Keep.Capture]
			if !ok || capture <= 0 {
				return compiledLayout{}, layoutError(id, at+".keep_capture.capture", "capture group is missing from the pattern")
			}
			layout.parts = append(layout.parts, compiledLayoutPart{capture: capture, keep: part.Keep.Chars})
		case part.Hide != nil && part.Literal == nil:
			capture, known := captures[part.Hide.Capture]
			if part.Hide.Capture == catalog.CaptureValue {
				capture, known = normalizedValue, true
			}
			if !known || capture == ambiguousName {
				return compiledLayout{}, layoutError(id, at+".hide.capture", "capture group is missing from the pattern or named twice")
			}
			if part.Hide.Type.Category() != category {
				return compiledLayout{}, layoutError(id, at+".hide.type", "type belongs to another category")
			}
			source := capture
			if source == normalizedValue {
				source = value
			}
			if len(definition.Parts) > 1 && (source == value || source == wholeMatch) {
				return compiledLayout{}, layoutError(id, at+".hide.capture", "with several parts each one hides its own group, not the whole value")
			}
			if _, duplicate := targets[source]; duplicate {
				return compiledLayout{}, layoutError(id, at+".hide.capture", "group is already hidden by another part")
			}
			targets[source] = struct{}{}
			layout.parts = append(layout.parts, compiledLayoutPart{capture: capture, entity: part.Hide.Type})
		case part.Literal != nil && part.Hide == nil && *part.Literal != "":
			layout.parts = append(layout.parts, compiledLayoutPart{literal: *part.Literal})
		default:
			return compiledLayout{}, layoutError(id, at, "")
		}
	}
	if len(targets) == 0 {
		return compiledLayout{}, layoutError(id, "layout.parts", "nothing is hidden")
	}
	if definition.OpaqueTokens && len(targets) < 2 {
		return compiledLayout{}, layoutError(id, "layout.opaque_tokens", "needs at least two hidden parts")
	}
	layout.targetCount = len(targets)
	return layout, nil
}

// compileOpaquePattern adds whole-token alternatives to the named targets.
// The alternatives contain no captures, so the original layout indices apply.
func (l compiledLayout) compileOpaquePattern(id domain.RuleID, source string) (*regexp.Regexp, error) {
	expr, err := syntax.Parse(source, syntax.Perl)
	if err != nil {
		return nil, configError(catalog.ConfigErrorInvalidRegex, id)
	}
	envelope, err := placeholder.EnvelopeSyntax()
	if err != nil {
		return nil, configError(catalog.ConfigErrorInvalidRegex, id)
	}
	targets := make(map[captureIndex]struct{}, l.targetCount)
	reserved := []rune(placeholder.Delimiters)
	separated := true
	for _, part := range l.parts {
		if part.literal != "" {
			reserved = append(reserved, []rune(part.literal)...)
			separated = true
			continue
		}
		if !separated {
			return nil, configError(catalog.ConfigErrorInvalidLayout, id)
		}
		targets[part.capture] = struct{}{}
		separated = false
	}
	if !addOpaqueAlternatives(expr, targets, envelope, reserved) {
		return nil, layoutError(id, "layout.opaque_tokens", fmt.Sprintf("hidden captures must be nonempty and exclude delimiters and literal separators %q", string(reserved)))
	}
	matcher, err := regexp.Compile(expr.String())
	if err != nil {
		return nil, configError(catalog.ConfigErrorInvalidRegex, id)
	}
	return matcher, nil
}

func addOpaqueAlternatives(expr *syntax.Regexp, targets map[captureIndex]struct{}, envelope *syntax.Regexp, reserved []rune) bool {
	for _, sub := range expr.Sub {
		if !addOpaqueAlternatives(sub, targets, envelope, reserved) {
			return false
		}
	}
	if _, target := targets[captureIndex(expr.Cap)]; expr.Op == syntax.OpCapture && target {
		if minimumMatchWidth(expr.Sub[0]) == 0 || consumesReservedRune(expr.Sub[0], reserved) {
			return false
		}
		expr.Sub[0] = &syntax.Regexp{Op: syntax.OpAlternate, Sub: []*syntax.Regexp{expr.Sub[0], envelope}}
	}
	return true
}

func consumesReservedRune(expr *syntax.Regexp, reserved []rune) bool {
	switch expr.Op {
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return true // Both can consume either envelope delimiter.
	case syntax.OpLiteral:
		for i := range expr.Rune {
			literal := syntax.Inst{Op: syntax.InstRune, Rune: expr.Rune[i : i+1], Arg: uint32(expr.Flags)}
			if slices.ContainsFunc(reserved, literal.MatchRune) {
				return true
			}
		}
	case syntax.OpCharClass:
		class := syntax.Inst{Op: syntax.InstRune, Rune: expr.Rune}
		return slices.ContainsFunc(reserved, class.MatchRune)
	}
	return slices.ContainsFunc(expr.Sub, func(sub *syntax.Regexp) bool { return consumesReservedRune(sub, reserved) })
}

// cover verifies all geometry before the caller materializes any target.
// Opaque tokens may occupy only a complete hidden part in an opted-in match.
// tokens begins with the first protected token that intersects the value.
func (l compiledLayout) cover(text string, match []int, value domain.Span, tokens []placeholder.Token) (int, error) {
	cursor := value.Start
	openTargets := 0
	tokenIndex := 0
	for _, part := range l.parts {
		var span domain.Span
		if part.literal != "" {
			length := domain.ByteOffset(len(part.literal))
			if length > value.End-cursor || text[cursor:cursor+length] != string(part.literal) {
				return 0, layoutGeometryError()
			}
			span = domain.Span{Start: cursor, End: cursor + length}
		} else {
			span = part.hiddenSpan(match, value)
			if span.Start != cursor || span.End <= span.Start || span.End > value.End {
				return 0, layoutGeometryError()
			}
		}
		if part.keep != "" && strings.ContainsFunc(text[span.Start:span.End], func(r rune) bool { return !strings.ContainsRune(part.keep, r) }) {
			return 0, layoutGeometryError()
		}
		cursor = span.End
		if tokenIndex < len(tokens) && tokens[tokenIndex].Span.Start < cursor {
			if part.literal != "" || part.keep != "" || tokens[tokenIndex].Span != span {
				return 0, opaqueComponentError()
			}
			tokenIndex++
		} else if part.literal == "" && part.keep == "" {
			openTargets++
		}
	}
	if cursor != value.End {
		return 0, layoutGeometryError()
	}
	return openTargets, nil
}

func layoutGeometryError() *domain.Error {
	return &domain.Error{Code: domain.ErrorCodeInvalidLayoutGeometry}
}

func opaqueComponentError() *domain.Error {
	return &domain.Error{Code: domain.ErrorCodeInvalidOpaqueComponent}
}

func regexpCaptures(pattern *regexp.Regexp) map[catalog.Capture]captureIndex {
	captures := map[catalog.Capture]captureIndex{catalog.CaptureMatch: wholeMatch}
	for index, name := range pattern.SubexpNames() {
		if index == 0 {
			continue
		}
		if index <= 99 {
			captures[catalog.Capture("$"+strconv.Itoa(index))] = captureIndex(index)
		}
		if name != "" {
			key := catalog.Capture(name)
			if _, duplicate := captures[key]; duplicate {
				captures[key] = ambiguousName
			} else {
				captures[key] = captureIndex(index)
			}
		}
	}
	return captures
}

func layoutError(id domain.RuleID, field, detail string) *catalog.ConfigError {
	return &catalog.ConfigError{Kind: catalog.ConfigErrorInvalidLayout, RuleID: id, Field: field, Detail: detail}
}
