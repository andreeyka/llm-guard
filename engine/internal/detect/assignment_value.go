package detect

import (
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"regexp"
	"regexp/syntax"
	"strings"
	"unicode"
)

const (
	maxAssignmentGap   = 2 // Horizontal ASCII spaces/tabs on each side of a separator.
	assignmentGapRunes = " \t"
)

// supportsAssignmentMarker proves a bounded marker language. Group 1
// is the complete label; the only suffix is an optional closing label quote,
// a bounded horizontal gap, and exactly one of '=', ':' or '-'. No assertion,
// left delimiter, LF or part of the value belongs to the match.
func supportsAssignmentMarker(pattern *regexp.Regexp, labelIndex captureIndex) bool {
	if labelIndex != 1 {
		return false
	}
	expr, err := syntax.Parse(pattern.String(), syntax.Perl)
	if err != nil || expr.Op != syntax.OpConcat || expr.Sub[0].Op != syntax.OpCapture {
		return false
	}
	label := expr.Sub[0].Sub[0]
	switch pattern.NumSubexp() {
	case 1:
		if assignmentLabelShape(label) != labelRequiresNonHex {
			return false
		}
	case 2:
		if !supportsQualifiedAssignmentLabel(label) {
			return false
		}
	default:
		return false
	}
	suffix := expr.Sub[1:]
	if len(suffix) > 1 && suffix[0].Op == syntax.OpQuest && markerRuneIn(suffix[0].Sub[0], `"'`) {
		suffix = suffix[1:]
	}
	if len(suffix) > 1 && boundedAssignmentGap(suffix[0]) {
		suffix = suffix[1:]
	}
	return len(suffix) == 1 && markerRuneIn(suffix[0], "=:-")
}

func boundedAssignmentGap(expr *syntax.Regexp) bool {
	return (expr.Op == syntax.OpQuest || expr.Op == syntax.OpRepeat && expr.Min == 0 && expr.Max > 0 && expr.Max <= maxAssignmentGap) &&
		markerRuneIn(expr.Sub[0], assignmentGapRunes)
}

// The only permitted overlap is one explicit (?:qualifier_)?(base) family.
// Both forms share the very same base regexp and separator, so an eligible
// base cannot disappear inside the longer match. Group 2 reports that
// exact base position. All other alternatives lack any eligible interior start.
func supportsQualifiedAssignmentLabel(expr *syntax.Regexp) bool {
	alternatives := []*syntax.Regexp{expr}
	if expr.Op == syntax.OpAlternate {
		alternatives = expr.Sub
	}
	family := false
	for _, label := range alternatives {
		if assignmentLabelShape(label) == labelRequiresNonHex {
			continue
		}
		if family || label.Op != syntax.OpConcat || len(label.Sub) != 2 {
			return false
		}
		qualifier, base := label.Sub[0], label.Sub[1]
		if qualifier.Op != syntax.OpQuest || base.Op != syntax.OpCapture || base.Cap != 2 || assignmentLabelShape(base.Sub[0]) != labelRequiresNonHex {
			return false
		}
		literal := qualifier.Sub[0]
		n := len(literal.Rune)
		if literal.Op != syntax.OpLiteral || n < 2 || literal.Rune[n-1] != '_' ||
			assignmentLiteralShape(literal.Rune[:n-1], literal.Flags&syntax.FoldCase != 0) != labelRequiresNonHex {
			return false
		}
		family = true
	}
	return family
}

func markerRuneIn(expr *syntax.Regexp, allowed string) bool {
	switch expr.Op {
	case syntax.OpLiteral:
		return len(expr.Rune) == 1 && strings.ContainsRune(allowed, expr.Rune[0])
	case syntax.OpCharClass:
		for i := 0; i < len(expr.Rune); i += 2 {
			for r := expr.Rune[i]; r <= expr.Rune[i+1]; r++ {
				if !strings.ContainsRune(allowed, r) {
					return false
				}
			}
		}
		return len(expr.Rune) != 0
	default:
		return false
	}
}

type labelShape uint8

const (
	invalidLabel labelShape = iota
	labelMayBeAllHex
	labelRequiresNonHex
)

// Each accepted letter also fails the source lead check. It cannot hide an
// eligible start immediately after it, even when RE2 folds it to another rune.
// A mandatory non-hex letter also rules out a wholly hex label.
func assignmentLabelShape(expr *syntax.Regexp) labelShape {
	switch expr.Op {
	case syntax.OpLiteral:
		return assignmentLiteralShape(expr.Rune, expr.Flags&syntax.FoldCase != 0)
	case syntax.OpCharClass:
		shape := labelRequiresNonHex
		for i := 0; i < len(expr.Rune); i += 2 {
			for r := expr.Rune[i]; r <= expr.Rune[i+1]; r++ {
				if !sourceAssignmentLetter(r) {
					return invalidLabel
				}
				if asciiHex(r) {
					shape = labelMayBeAllHex
				}
			}
		}
		return shape
	case syntax.OpConcat, syntax.OpAlternate:
		shape := labelMayBeAllHex
		if expr.Op == syntax.OpAlternate {
			shape = labelRequiresNonHex
		}
		for _, sub := range expr.Sub {
			part := assignmentLabelShape(sub)
			if part == invalidLabel {
				return invalidLabel
			}
			if expr.Op == syntax.OpAlternate {
				shape = min(shape, part)
			} else {
				shape = max(shape, part)
			}
		}
		return shape
	case syntax.OpEmptyMatch:
		// RE2 factors literal alternatives and can introduce an empty suffix.
		return labelMayBeAllHex
	default:
		return invalidLabel
	}
}

func assignmentLiteralShape(runes []rune, ignoreCase bool) labelShape {
	shape := labelMayBeAllHex
	for _, r := range runes {
		nonHex := !asciiHex(r)
		if !sourceAssignmentLetter(r) {
			return invalidLabel
		}
		if ignoreCase {
			for folded := unicode.SimpleFold(r); folded != r; folded = unicode.SimpleFold(folded) {
				if !sourceAssignmentLetter(folded) {
					return invalidLabel
				}
				nonHex = nonHex && !asciiHex(folded)
			}
		}
		if nonHex {
			shape = labelRequiresNonHex
		}
	}
	return shape
}

func sourceAssignmentLetter(r rune) bool {
	folded := sourceDampenerFold(r) // Existing source [a-z] IGNORECASE alphabet.
	return folded >= 'a' && folded <= 'z'
}

func asciiHex(r rune) bool {
	return asciiDigit(r) || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F'
}

func assignmentQuote(b byte) bool { return b == '"' || b == '\'' }

// Select the first eligible start among the positions already verified in
// this match. The base and qualified labels share a separator and value
// position; there is no additional search or retry after policy rejection.
func assignmentMarker(text string, match []int) (domain.Span, bool) {
	full := wholeMatch.span(match)
	label := captureIndex(1).span(match)
	base := captureIndex(2).span(match)
	trailing := text[label.End] // Verified label capture ends before the separator.
	for _, label := range [...]domain.Span{label, base} {
		if label.End == 0 {
			continue
		}
		lead := runeBefore(text, int(label.Start))
		if !sourceAssignmentLetter(lead) && (!assignmentQuote(trailing) || lead == rune(trailing)) {
			return domain.Span{Start: label.Start, End: full.End}, true
		}
	}
	return domain.Span{}, false
}

func captureAssignment(a catalog.AssignmentValue, text string, marker domain.Span, fence int) (matchSpans, bool) {
	// The fence is the next verified, structurally eligible marker of this
	// rule (even if its value fails policy), or end of input. Read forwards
	// only from the confirmed separator, never search for the value start.
	start := int(marker.End)
	for gap := 0; gap < maxAssignmentGap && start < fence && strings.IndexByte(assignmentGapRunes, text[start]) >= 0; gap++ {
		start++
	}
	if start < fence && assignmentQuote(text[start]) {
		start++
	}
	end := start
	for end < fence && end-start < a.MaxWidth && asciiHex(rune(text[end])) {
		end++
	}
	if end-start < a.MinWidth {
		return matchSpans{}, false
	}
	// Source-compatible extent: the declared cap selects the first bytes
	// even in a longer run; the immediately adjacent closing quote is
	// independent of the opener and belongs only to the context range.
	consumed := end
	if end < fence && assignmentQuote(text[end]) {
		consumed++
	}
	full := domain.Span{Start: marker.Start, End: domain.ByteOffset(consumed)}
	return matchSpans{
		match: full, context: full,
		value: domain.Span{Start: domain.ByteOffset(start), End: domain.ByteOffset(end)},
	}, true
}
