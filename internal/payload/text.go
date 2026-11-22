package payload

import (
	"context"
	"llm-guard/internal/domain"
	"llm-guard/internal/placeholder"
	"strings"
)

type Resolver interface {
	Resolve(context.Context, domain.Placeholder) (domain.SecretText, bool, error)
}

func RestoreEdits(ctx context.Context, resolver Resolver, text string) ([]domain.BodyEdit, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	tokens, err := placeholder.ScanBounded(text, domain.DefaultMaxTokens)
	if err != nil {
		return nil, err
	}
	var edits []domain.BodyEdit
	for _, token := range tokens {
		if token.Namespace != domain.NamespaceGo {
			continue
		}
		start, end := int(token.Span.Start), int(token.Span.End)
		value, ok, e := resolver.Resolve(ctx, domain.Placeholder(text[start:end]))
		if e != nil {
			return nil, e
		}
		if ok {
			edits = append(edits, domain.BodyEdit{Start: start, End: end, Replacement: value.Reveal()})
		}
	}
	return edits, ctx.Err()
}
func RestoreText(ctx context.Context, resolver Resolver, text string) (string, error) {
	edits, e := RestoreEdits(ctx, resolver, text)
	if e != nil {
		return "", e
	}
	return splice(text, edits), nil
}
func splice(text string, edits []domain.BodyEdit) string {
	if len(edits) == 0 {
		return text
	}
	var b strings.Builder
	last := 0
	for _, e := range edits {
		b.WriteString(text[last:e.Start])
		b.WriteString(e.Replacement)
		last = e.End
	}
	b.WriteString(text[last:])
	return b.String()
}
