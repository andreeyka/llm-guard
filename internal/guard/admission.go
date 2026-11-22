package guard

import (
	"encoding/json"
	"llm-guard/internal/domain"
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

func route(path string, h http.Header, m inputMeta, sniff bool) (domain.WireFormat, string) {
	switch {
	case path == "/v1/chat/completions" || azureChat.MatchString(path):
		return domain.WireFormatOpenAIChat, ""
	case path == "/v1/responses" || path == "/openai/v1/responses":
		return domain.WireFormatOpenAIResponses, ""
	case path == "/v1/messages":
		return domain.WireFormatClaude, ""
	case strings.HasSuffix(path, ":generateContent") || strings.HasSuffix(path, ":streamGenerateContent"):
		return domain.WireFormatGemini, ""
	}
	if !sniff {
		return "", ""
	}
	var options []domain.WireFormat
	if m.Model != "" && m.Input != nil {
		options = append(options, domain.WireFormatOpenAIResponses)
	}
	if m.Model != "" && len(m.Messages) > 0 && m.Messages[0].Role != "" && m.Messages[0].Content != nil {
		if h.Get("Anthropic-Version") != "" || m.MaxTokens != nil && (m.System != nil || m.Messages[0].Content[0] == '[') {
			options = append(options, domain.WireFormatClaude)
		} else {
			options = append(options, domain.WireFormatOpenAIChat)
		}
	}
	if len(m.Contents) > 0 && len(m.Contents[0].Parts) > 0 {
		options = append(options, domain.WireFormatGemini)
	}
	if len(options) == 1 {
		return options[0], ""
	}
	if len(options) > 1 {
		return "", "ambiguous_format"
	}
	return "", ""
}
