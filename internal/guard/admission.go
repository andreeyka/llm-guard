package guard

import (
	"encoding/json"
	"github.com/andreeyka/llm-guard/console/endpoints"
	"github.com/andreeyka/llm-guard/engine"
	"mime"
	"net/http"
	"strings"
)

func jsonMedia(h http.Header) bool {
	typ, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	return err == nil && (typ == "application/json" || strings.HasSuffix(typ, "+json"))
}

type inputMeta struct {
	Model    string `json:"model"`
	Messages []struct {
		Role    string
		Content json.RawMessage
	} `json:"messages"`
	Contents []struct {
		Parts []json.RawMessage `json:"parts"`
	} `json:"contents"`
	Input     json.RawMessage `json:"input"`
	System    json.RawMessage `json:"system"`
	MaxTokens json.RawMessage `json:"max_tokens"`
	Stream    bool            `json:"stream"`
	Previous  string          `json:"previous_response_id"`
	// A Responses turn may continue a stored response, conversation or
	// prompt without new input; a Gemini turn may rest on cached content
	// or wrap its payload in a Cloud Code / Antigravity request envelope.
	Prompt             json.RawMessage `json:"prompt"`
	Conversation       json.RawMessage `json:"conversation"`
	CachedContent      string          `json:"cachedContent"`
	CachedContentSnake string          `json:"cached_content"`
	Request            json.RawMessage `json:"request"`
	Store              *bool           `json:"store"`
	Thread             struct {
		Type     string
		Previous string `json:"previous_message_id"`
	} `json:"thread"`
}

// route decides the format of a protected request from its endpoint and
// body. A known format must agree with the body; an auto endpoint reads the
// body only when sniffing is on. Every empty format comes with a reason.
func route(entry endpoints.Entry, h http.Header, m inputMeta, sniff bool) (engine.Format, string) {
	if entry.Support == "unsupported" {
		return "", "unsupported_operation"
	}
	format := engine.Format(entry.Format)
	if format == "auto" {
		format = ""
	}
	// The body form is checked for a generation, whose answer is restored
	// in the same format. Every other operation (count_tokens, complete,
	// embed, store) has its own body form, read whole by the format registry.
	if format != "" && entry.Operation != "" && entry.Operation != engine.Generate {
		return format, ""
	}
	hasInput := len(m.Input) > 0 && (m.Input[0] == '"' || m.Input[0] == '[')
	hasMessages := len(m.Messages) > 0
	hasContents := len(m.Contents) > 0 && len(m.Contents[0].Parts) > 0
	if format != "" {
		var consistent bool
		switch format {
		case engine.OpenAIResponses:
			continued := len(m.Input) == 0 && (m.Previous != "" || len(m.Prompt) > 0 || len(m.Conversation) > 0)
			consistent = (hasInput || continued) && !hasMessages && !hasContents
		case engine.OpenAIChat, engine.Claude:
			consistent = hasMessages && !hasInput && !hasContents
		case engine.Gemini:
			cached := len(m.Contents) == 0 && (m.CachedContent != "" || m.CachedContentSnake != "")
			var hasWrappedContents, wrappedCached bool
			if len(m.Request) > 0 && m.Request[0] == '{' {
				var wrapped struct {
					Contents []struct {
						Parts []json.RawMessage `json:"parts"`
					} `json:"contents"`
					CachedContent      string `json:"cachedContent"`
					CachedContentSnake string `json:"cached_content"`
				}
				if json.Unmarshal(m.Request, &wrapped) == nil {
					hasWrappedContents = len(wrapped.Contents) > 0 && len(wrapped.Contents[0].Parts) > 0
					wrappedCached = len(wrapped.Contents) == 0 && (wrapped.CachedContent != "" || wrapped.CachedContentSnake != "")
				}
			}
			consistent = (hasContents || cached || hasWrappedContents || wrappedCached) && !hasMessages && !hasInput
		}
		if consistent {
			return format, ""
		}
		return "", "format_conflict"
	}
	if !sniff {
		return "", "unknown_format"
	}
	if hasInput && !hasMessages && !hasContents {
		return engine.OpenAIResponses, ""
	}
	if hasContents && !hasMessages && !hasInput {
		return engine.Gemini, ""
	}
	if hasMessages && !hasInput && !hasContents && h.Get("Anthropic-Version") != "" {
		return engine.Claude, ""
	}
	if hasMessages || hasContents || hasInput {
		return "", "ambiguous_format"
	}
	return "", "unknown_format"
}
