package detect

import (
	"context"
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/placeholder"
	"slices"
	"strings"
	"unicode/utf8"
)

type matchSpans struct {
	match   domain.Span
	value   domain.Span
	context domain.Span
}

type scanState struct {
	azure      azureStorageScan
	nextMarker domain.Span
	nextRaw    domain.Span
}

func (r *compiledRule) findMatches(text string, opaque bool, s *scratch, limit int, budget *domain.WorkBudget) ([][]int, error) {
	if r.lexicon != nil {
		return r.lexicon.find(text, s, limit, r.rule.Boundary, budget)
	}
	plan, pattern := r.anchorPlan, r.pattern
	if opaque {
		plan, pattern = r.opaqueAnchor, r.opaquePattern
	}
	if plan != nil && s.validUTF8 {
		matches, complete, err := plan.find(text, s, limit, budget)
		if complete || err != nil {
			return matches, err
		}
	}
	// Windows an incomplete anchor plan already examined stay charged; the
	// retry pays for the bytes it reads itself, as it reads them.
	if opaque {
		if err := budget.ChargeVerification(len(text), 1); err != nil {
			return nil, err
		}
		return pattern.FindAllStringSubmatchIndex(text, limit), nil
	}
	return r.matcher.find(text, s, limit, budget)
}

func (r *compiledRule) scan(ctx context.Context, boundaries *textBoundaries, budget *domain.WorkBudget, candidates []candidate, s *scratch, exceptions *exceptions, field *FieldContext) ([]candidate, error) {
	remaining, err := budget.RemainingCandidates()
	if err != nil {
		return nil, err
	}
	text, protected := boundaries.text, boundaries.protected
	matches, err := r.findMatches(text, r.opaquePattern != nil && len(protected) > 0, s, remaining+1, budget)
	if err != nil {
		return nil, err
	}
	if r.slidePattern != nil {
		if matches, err = r.slide(text, matches, budget); err != nil {
			return nil, err
		}
	}
	if err := budget.ChargeCandidates(len(matches)); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	state := scanState{}
	// The following structural marker bounds a recovered assignment value.
	for i := len(matches) - 1; i >= 0; i-- {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		match := matches[i]
		spans, err := r.spans(text, match, &state)
		if err != nil {
			return nil, err
		}
		if spans.value == (domain.Span{}) {
			continue
		}
		value, opaque, err := r.sourceValue(boundaries, spans, &state, budget)
		if err != nil {
			return nil, err
		}
		if value == (domain.Span{}) {
			continue
		}
		first := len(candidates)
		var lexeme domain.Lexeme
		if r.lexicon != nil {
			lexeme = s.lexemes[i]
		}
		candidates, err = r.addCandidates(text, match, value, opaque, protected, lexeme, candidates, budget)
		if err != nil {
			return nil, err
		}
		if exceptions != nil && len(candidates) > first {
			kept, err := exceptions.filter(text[value.Start:value.End], r.rule.ID, candidates[first:], budget, field)
			if err != nil {
				return nil, err
			}
			candidates = candidates[:first+len(kept)]
		}
	}
	return candidates, nil
}

func (r *compiledRule) addCandidates(text string, match []int, value domain.Span, opaque, protected []placeholder.Token, lexeme domain.Lexeme, candidates []candidate, budget *domain.WorkBudget) ([]candidate, error) {
	if r.layout.structured.Format != "" {
		return r.addStructured(text, value, candidates, protected, budget)
	}
	open, err := r.layout.cover(text, match, value, opaque)
	if err != nil {
		return nil, err
	}
	if open == 0 {
		return candidates, nil
	}
	if r.layout.targetCount > 1 {
		if err := budget.ChargeCandidates(open); err != nil {
			return nil, err
		}
	}
	var group *componentGroup
	if len(r.layout.parts) > 1 {
		group = &componentGroup{span: value, rank: r.rank, rule: r.rule.ID}
	}
	for _, part := range r.layout.parts {
		if part.literal != "" || part.keep != "" {
			continue
		}
		candidates, err = appendUnprotected(candidates, candidate{
			finding: domain.Finding{
				RuleID: r.rule.ID, Category: r.rule.Category, Type: part.entity, Action: domain.Enforce,
				Span: part.hiddenSpan(match, value), Lexeme: lexeme,
			},
			group: group, rank: r.rank,
			specificity: r.rule.Specificity,
		}, protected, budget)
		if err != nil {
			return nil, err
		}
	}
	return candidates, nil
}

func (r *compiledRule) spans(text string, match []int, state *scanState) (matchSpans, error) {
	full := wholeMatch.span(match)
	capture := r.layout.selectValue(match)
	if full.Start > capture.Start || capture.End <= capture.Start || capture.End > full.End {
		return matchSpans{}, layoutGeometryError()
	}
	if r.assignment == nil {
		anchor := r.context.span(match)
		if anchor.Start > capture.Start || anchor.End < capture.End {
			return matchSpans{}, layoutGeometryError()
		}
		return matchSpans{match: full, value: capture, context: anchor}, nil
	}
	next := state.nextRaw
	state.nextRaw = full
	marker, eligible := assignmentMarker(text, match)
	if !eligible {
		return matchSpans{}, nil
	}
	fence := len(text)
	if state.nextMarker.End != 0 {
		fence = int(state.nextMarker.Start)
	}
	state.nextMarker = marker
	spans, valid := captureAssignment(*r.assignment, text, marker, fence)
	if !valid || next.End != 0 && spans.value.End > next.Start {
		return matchSpans{}, nil
	}
	return spans, nil
}

func (r *compiledRule) sourceValue(boundaries *textBoundaries, spans matchSpans, state *scanState, budget *domain.WorkBudget) (domain.Span, []placeholder.Token, error) {
	text := boundaries.text
	start, end := int(spans.value.Start), int(spans.value.End)
	matchEnd := int(spans.match.End)
	contextStart, contextEnd := int(spans.context.Start), int(spans.context.End)

	if r.opaquePattern != nil && len(boundaries.protected) > 0 {
		first := firstProtected(boundaries.protected, spans.value.Start)
		if first < len(boundaries.protected) && boundaries.protected[first].Span.Start < spans.value.End {
			// Opaque layouts mask the remaining targets once every component fits
			// the declared structure. Whole-value validators need bytes we lack.
			if !boundaries.valid(start, end, matchEnd, r.rule.Boundary) || dampened(text, contextStart, contextEnd, r.rule.ContextDampeners) {
				return domain.Span{}, nil, nil
			}
			return spans.value, boundaries.protected[first:], nil
		}
	}
	for _, validator := range r.validators {
		if validator.normalize != nil {
			start, end = validator.normalize(text, start, end)
		}
	}
	if start < int(spans.value.Start) || end <= start || end > int(spans.value.End) {
		return domain.Span{}, nil, layoutGeometryError()
	}
	if !boundaries.valid(start, end, matchEnd, r.rule.Boundary) {
		return domain.Span{}, nil, nil
	}
	if r.notPreceded != nil {
		if preceded, err := precededBy(r.notPreceded, text, int(spans.match.Start), budget); err != nil || preceded {
			return domain.Span{}, nil, err
		}
	}
	value := text[start:end]
	if r.rule.Boundary == catalog.BoundaryDNS && len(value) > 253 ||
		r.rule.MinLength > 0 && utf8.RuneCountInString(value) < r.rule.MinLength ||
		r.rule.MinEntropy > 0 && shannonEntropy(value) < r.rule.MinEntropy ||
		banned(value, r.rule.Banlist) {
		return domain.Span{}, nil, nil
	}
	allowed, err := allowedValue(value, r.allowlist, budget)
	if err != nil {
		return domain.Span{}, nil, err
	}
	if allowed || hasStopword(value, r.rule.Stopwords) || dampened(text, contextStart, contextEnd, r.rule.ContextDampeners) {
		return domain.Span{}, nil, nil
	}
	input := validationInput{prefix: text[spans.match.Start:start], value: value}
	for _, validator := range r.validators {
		if !validator.validate(input) {
			return domain.Span{}, nil, nil
		}
	}
	normalized := domain.Span{Start: domain.ByteOffset(start), End: domain.ByteOffset(end)}
	for _, behavior := range r.behaviors {
		if !secretBehaviorAccepts(behavior, text, normalized, spans.match, &state.azure) {
			return domain.Span{}, nil, nil
		}
	}
	if r.quotedBase64 {
		normalized = extendQuotedBase64(text, normalized)
	}
	return normalized, nil, nil
}

func hasStopword(value string, words []string) bool {
	if len(words) == 0 {
		return false
	}
	lowered := pythonLower(value)
	return slices.ContainsFunc(words, func(word string) bool { return strings.Contains(lowered, word) })
}
