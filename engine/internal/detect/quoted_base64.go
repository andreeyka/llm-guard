package detect

import (
	"encoding/base64"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"strings"
)

const quotedBase64MaxWidth = 150

// extendQuotedBase64 runs only after the original capture passed its policy.
// The suffix must close the same quote within the bounded value width.
func extendQuotedBase64(text string, span domain.Span) domain.Span {
	start, end := int(span.Start), int(span.End)
	if start <= 0 || end <= start || end >= len(text) || end-start >= quotedBase64MaxWidth || text[end] != '/' {
		return span
	}
	quote := text[start-1]
	if quote != '\'' && quote != '"' {
		return span
	}
	window := text[end:][:min(len(text)-end, quotedBase64MaxWidth-(end-start)+1)]
	closing := strings.IndexByte(window, quote)
	if closing < 2 || window[closing-1] != '=' {
		return span
	}
	end += closing
	value := text[start:end]
	if strings.ContainsAny(value, "\r\n") {
		return span
	}
	var decoded [quotedBase64MaxWidth]byte
	if _, err := base64.StdEncoding.Decode(decoded[:], []byte(value)); err != nil {
		return span
	}
	span.End = domain.ByteOffset(end)
	return span
}
