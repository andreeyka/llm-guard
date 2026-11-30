package guard

import (
	"encoding/json"
	"github.com/andreeyka/llm-guard/console/endpoints"
	"github.com/andreeyka/llm-guard/engine/domain"
	"mime"
	"net/http"
	"regexp"
	"strings"
)

var azureChat = regexp.MustCompile(`^/openai/deployments/[^/]+/chat/completions$`)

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
	Store     *bool           `json:"store"`
	Thread    struct {
		Type     string
		Previous string `json:"previous_message_id"`
	} `json:"thread"`
}

var geminiPath = regexp.MustCompile(`^/(?:v1(?:beta)?/models/[^/]+|v1/projects/[^/]+/locations/[^/]+/publishers/google/models/[^/]+):(?:generateContent|streamGenerateContent)$`)

func pathFormat(path string) domain.WireFormat {
	switch {
	case path == "/v1/chat/completions" || path == "/openai/v1/chat/completions" || azureChat.MatchString(path):
		return domain.WireFormatOpenAIChat
	case path == "/v1/responses" || path == "/openai/v1/responses":
		return domain.WireFormatOpenAIResponses
	case path == "/v1/messages":
		return domain.WireFormatClaude
	case geminiPath.MatchString(path):
		return domain.WireFormatGemini
	}
	return ""
}

// A path or an explicit registration disambiguates the two messages protocols.
// On arbitrary services, a model-like JSON shape alone is insufficient.
func route(entry endpoints.Entry, path string, h http.Header, m inputMeta, sniff bool) (domain.WireFormat, string) {
	if entry.Support == "unsupported" {
		return "", "unsupported_operation"
	}
	format := entry.Format
	if format == "" || format == "auto" {
		format = pathFormat(path)
	}
	registered := entry.ID != ""
	if format == "" && !registered {
		return "", ""
	}
	hasInput := len(m.Input) > 0 && (m.Input[0] == '"' || m.Input[0] == '[')
	hasMessages := len(m.Messages) > 0
	hasContents := len(m.Contents) > 0 && len(m.Contents[0].Parts) > 0
	if format != "" {
		var consistent bool
		switch format {
		case domain.WireFormatOpenAIResponses:
			consistent = hasInput && !hasMessages && !hasContents
		case domain.WireFormatOpenAIChat, domain.WireFormatClaude:
			consistent = hasMessages && !hasInput && !hasContents
		case domain.WireFormatGemini:
			consistent = hasContents && !hasMessages && !hasInput
		}
		if consistent {
			return format, ""
		}
		if registered {
			return "", "format_conflict"
		}
		return "", ""
	}
	if !sniff {
		return "", "unknown_format"
	}
	if hasInput && !hasMessages && !hasContents {
		return domain.WireFormatOpenAIResponses, ""
	}
	if hasContents && !hasMessages && !hasInput {
		return domain.WireFormatGemini, ""
	}
	if hasMessages && !hasInput && !hasContents && h.Get("Anthropic-Version") != "" {
		return domain.WireFormatClaude, ""
	}
	if hasMessages || hasContents || hasInput {
		return "", "ambiguous_format"
	}
	return "", "unknown_format"
}
