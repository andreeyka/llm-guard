package maskcore

import (
	"fmt"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/alias"
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/placeholder"
)

// wireDelta is one SSE text delta of a format, as the provider streams it.
func wireDelta(f domain.WireFormat, idx int, s string) string {
	switch f {
	case domain.WireFormatOpenAIChat:
		return fmt.Sprintf("data: {\"choices\":[{\"index\":%d,\"delta\":{\"content\":%q}}]}\r\n\r\n", idx, s)
	case domain.WireFormatGemini:
		return fmt.Sprintf("data: {\"candidates\":[{\"index\":%d,\"content\":{\"parts\":[{\"text\":%q}]}}]}\r\n\r\n", idx, s)
	case domain.WireFormatClaude:
		return fmt.Sprintf("event: content_block_delta\r\ndata: {\"type\":\"content_block_delta\",\"index\":%d,\"delta\":{\"type\":\"text_delta\",\"text\":%q}}\r\n\r\n", idx, s)
	default:
		return fmt.Sprintf("event: response.output_text.delta\r\ndata: {\"type\":\"response.output_text.delta\",\"item_id\":\"i%d\",\"output_index\":%d,\"content_index\":0,\"sequence_number\":7,\"delta\":%q}\r\n\r\n", idx, idx, s)
	}
}

// syntheticEmailMarker is how ada@lab.test is masked under the fixture key.
const syntheticEmailMarker = "[dlp:login:7P-l_po_]@[dlp:domain:O88xZYid]"

// markerIn returns the first marker of a kind in text.
func markerIn(t *testing.T, text string, kind domain.EntityType) string {
	t.Helper()
	for _, token := range placeholder.Scan(text) {
		if token.Type == kind {
			return text[token.Span.Start:token.Span.End]
		}
	}
	t.Fatalf("missing %s marker in %q", kind, text)
	return ""
}

// aliasMasks masks every built-in rule that can alias with aliases.
func aliasMasks(t testing.TB) *alias.Set {
	t.Helper()
	c, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range c.Rules {
		if r.AcceptsMaskMode(catalog.MaskAlias) {
			c.Rules[i] = r.WithMaskMode(catalog.MaskAlias)
		}
	}
	set, err := alias.Compile(c.Rules)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// builtinMasks masks as the built-in rules declare.
func builtinMasks(t testing.TB) *alias.Set {
	t.Helper()
	c, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	set, err := alias.Compile(c.Rules)
	if err != nil {
		t.Fatal(err)
	}
	return set
}
