package payload

import (
	"context"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/placeholder"
	"sort"
	"strings"
)

type Resolver interface {
	Resolve(context.Context, domain.Placeholder) (domain.SecretText, bool, error)
}

func RestoreEdits(ctx context.Context, resolver Resolver, text string) ([]domain.BodyEdit, error) {
	return RestoreEditsWithAliases(ctx, resolver, text, "", ResolverAliases(resolver))
}

func RestoreEditsWithAliases(ctx context.Context, resolver Resolver, text, before string, aliases *AliasMatcher) ([]domain.BodyEdit, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	tokens, err := placeholder.ScanBounded(text, domain.DefaultMaxTokens)
	if err != nil {
		return nil, err
	}
	aliasSpans, err := aliases.Spans(text, before, domain.DefaultMaxTokens-len(tokens))
	if err != nil {
		return nil, err
	}
	var spans []domain.Span
	for _, a := range aliasSpans {
		i := sort.Search(len(tokens), func(i int) bool { return tokens[i].Span.End > a.Start })
		if i == len(tokens) || tokens[i].Span.Start >= a.End {
			spans = append(spans, a)
		}
	}
	for _, token := range tokens {
		if token.Namespace != domain.NamespaceGo {
			continue
		}
		spans = append(spans, token.Span)
	}
	if len(aliasSpans) > 0 && len(tokens) > 0 {
		sort.Slice(spans, func(i, j int) bool { return spans[i].Start < spans[j].Start })
	}
	var edits []domain.BodyEdit
	for _, span := range spans {
		start, end := int(span.Start), int(span.End)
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
