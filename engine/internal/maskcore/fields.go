package maskcore

import (
	"context"
	"strings"

	"github.com/andreeyka/llm-guard/engine/internal/detect"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/payload"
	"github.com/andreeyka/llm-guard/engine/internal/protocol"
)

// Style is how a turn replaces what the rules find. It never changes what
// they find: every style runs the same catalog over the same fields.
type Style struct {
	// Aliases replaces text with fictional values of the same kind where a
	// generator exists, and with markers elsewhere. Structures always get
	// aliases, whatever the style.
	Aliases bool
	// AliasDomain is the DNS suffix of fictional domain names.
	AliasDomain string
}

// pass is one walk over a request with one engine and mode.
type pass struct {
	engine   *detect.Engine
	mode     domain.Mode
	budget   *domain.WorkBudget
	hits     []domain.Occurrence
	shadowed []domain.Shadowed
}

func (t *Turn) visitor(ctx context.Context, p *pass) protocol.FieldVisitor {
	return func(f protocol.Field) ([]domain.BodyEdit, error) { return t.maskField(ctx, p, f) }
}

// maskField replaces what the rules find in one field: each finding of a text
// gets one edit, and a structure is replaced whole, one edit per number.
func (t *Turn) maskField(ctx context.Context, p *pass, f protocol.Field) ([]domain.BodyEdit, error) {
	t.Fields++
	scan, err := t.read(ctx, p.engine, f, p.budget)
	if err != nil {
		return nil, err
	}
	mergeShadowed(&p.shadowed, scan.Lost)
	if err := p.budget.ChargeOccurrences(len(scan.Findings)); err != nil {
		return nil, err
	}
	var edits []domain.BodyEdit
	for _, finding := range scan.Findings {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		start, end := int(finding.Span.Start), int(finding.Span.End)
		original, err := domain.NewSecretText(f.Text[start:end])
		if err != nil {
			return nil, err
		}
		value := domain.Value{Type: finding.Type, Category: finding.Category, Original: original, Structure: f.Structure}
		replacement, err := t.replacement(ctx, p.mode, value, f, start)
		if err != nil {
			return nil, err
		}
		hit := domain.Occurrence{Direction: "request", Path: f.Path, RuleID: finding.RuleID, Type: finding.Type, Decoded: finding.Span, Original: original, Replacement: domain.Placeholder(replacement)}
		if f.Structure == "" {
			p.hits = append(p.hits, hit)
			edits = append(edits, domain.BodyEdit{Start: start, End: end, Replacement: replacement})
			continue
		}
		numbers, ok := f.Distribute(replacement)
		if !ok || start != 0 || end != len(f.Text) {
			return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
		for i, part := range f.Parts() {
			number := hit
			number.Path, number.PairKey = part.Path, hit.Replacement
			number.Original, _ = domain.NewSecretText(part.Text)
			number.Replacement = domain.Placeholder(numbers[i].Replacement)
			number.Decoded = domain.Span{End: domain.ByteOffset(len(part.Text))}
			p.hits = append(p.hits, number)
		}
		edits = append(edits, numbers...)
	}
	return edits, nil
}

// replacement is a reversible alias or marker in mask mode, and a fixed
// rendering in redact mode: the type name for text, zeros for a structure.
func (t *Turn) replacement(ctx context.Context, mode domain.Mode, v domain.Value, f protocol.Field, at int) (string, error) {
	switch {
	case mode == domain.Redact && v.Structure != "":
		return f.Zero(), nil
	case mode == domain.Redact:
		return "[" + strings.ToUpper(string(v.Type)) + "]", nil
	}
	token, err := t.mint(ctx, v, f.Text[:at])
	return string(token), err
}

// read runs one engine over a field. Aliases the conversation already issued
// are the proxy's own output, not data, and never count as findings.
func (t *Turn) read(ctx context.Context, engine *detect.Engine, f protocol.Field, b *domain.WorkBudget) (domain.ScanResult, error) {
	result, err := t.detect(ctx, engine, f, b)
	if err != nil || t.issued == nil || len(result.Findings) == 0 {
		return result, err
	}
	if f.Structure != "" {
		spans, err := issuedAliasSpans(f.Text, t.issued, b)
		if err != nil {
			return domain.ScanResult{}, err
		}
		for _, span := range spans {
			if span.Start == 0 && int(span.End) == len(f.Text) {
				result.Findings = nil
				break
			}
		}
		return result, nil
	}
	return protectAliasSpans(f.Text, t.issued, result, b)
}

func (t *Turn) fieldContext(f protocol.Field) detect.FieldContext {
	return detect.FieldContext{Endpoint: t.Endpoint, Path: f.Path, Key: f.Key, Structure: f.Structure, Immutable: f.Immutable}
}

// protectAliasSpans removes issued aliases from the findings, keeping both
// sides of a fresh capture that only partly overlaps an alias.
func protectAliasSpans(text string, matcher *payload.AliasMatcher, found domain.ScanResult, b *domain.WorkBudget) (domain.ScanResult, error) {
	opaque, err := issuedAliasSpans(text, matcher, b)
	if err != nil {
		return domain.ScanResult{}, err
	}
	if len(opaque) == 0 {
		return found, nil
	}
	var open []domain.Finding
	i := 0
	for _, f := range found.Findings {
		for i < len(opaque) && opaque[i].End <= f.Span.Start {
			i++
		}
		for j := i; j < len(opaque) && opaque[j].Start < f.Span.End; j++ {
			if f.Span.Start < opaque[j].Start {
				left := f
				left.Span.End = opaque[j].Start
				open = append(open, left)
			}
			f.Span.Start = max(f.Span.Start, opaque[j].End)
		}
		if f.Span.Start < f.Span.End {
			open = append(open, f)
		}
	}
	found.Findings = open
	return found, nil
}

// issuedAliasSpans shares verification and token accounting for text and structures.
func issuedAliasSpans(text string, matcher *payload.AliasMatcher, b *domain.WorkBudget) ([]domain.Span, error) {
	if err := b.ChargeVerification(len(text), 1); err != nil {
		return nil, err
	}
	remaining, err := b.RemainingTokens()
	if err != nil {
		return nil, err
	}
	spans, err := matcher.Spans(text, "", remaining)
	if err != nil {
		return nil, b.Reject()
	}
	if err := b.ChargeTokens(len(spans)); err != nil {
		return nil, err
	}
	return spans, nil
}
