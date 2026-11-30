package guard

import (
	"encoding/json"
	"mime"
	"net/http"
	"strings"

	"github.com/andreeyka/llm-guard/engine"
)

// wireFormat is one row of the protocol registry: the CPA SDK protocol name,
// the engine format, the framing CPA uses for that protocol on executor stream
// reads (and on client stream chunks), and the client-visible error shape.
// Every behavior that depends on the protocol is a column here, not a branch
// in a hook.
type wireFormat struct {
	SDK     string
	Engine  engine.Format
	Framing engine.Framing
	// refusalBody renders a refusal in the client protocol's error shape.
	refusalBody func(status int, code, message string) []byte
}

// formats is the closed set of protocols the plugin protects. All four are
// declared as executor input and output formats: an undeclared format makes
// CPA translate the payload and leak the untranslated original (03 E5.4).
// Stream framing is the stage-0 observation (09 G5): OpenAI Chat and Gemini
// stream reads are bare JSON events, Claude and Responses are raw SSE.
var formats = []wireFormat{
	{SDK: "openai", Engine: engine.OpenAIChat, Framing: engine.JSONDocument, refusalBody: openAIError},
	{SDK: "openai-response", Engine: engine.OpenAIResponses, Framing: engine.RawSSE, refusalBody: openAIError},
	{SDK: "claude", Engine: engine.Claude, Framing: engine.RawSSE, refusalBody: claudeError},
	{SDK: "gemini", Engine: engine.Gemini, Framing: engine.JSONDocument, refusalBody: geminiError},
}

func formatBySDK(name string) (wireFormat, bool) {
	for _, f := range formats {
		if f.SDK == name {
			return f, true
		}
	}
	return wireFormat{}, false
}

func sdkFormatNames() []string {
	out := make([]string, len(formats))
	for i, f := range formats {
		out[i] = f.SDK
	}
	return out
}

// genericRefusal renders refusals for protocols outside the registry.
func genericRefusal(status int, code, message string) []byte {
	return openAIError(status, code, message)
}

func openAIError(_ int, code, message string) []byte {
	return mustJSON(map[string]any{"error": map[string]any{"message": message, "type": "llm_guard_error", "code": code}})
}

func claudeError(status int, _ string, message string) []byte {
	kind := "api_error"
	switch {
	case status == http.StatusRequestEntityTooLarge:
		kind = "request_too_large"
	case status == http.StatusForbidden:
		kind = "permission_error"
	case status >= 400 && status < 500:
		kind = "invalid_request_error"
	case status == http.StatusServiceUnavailable:
		kind = "overloaded_error"
	}
	return mustJSON(map[string]any{"type": "error", "error": map[string]any{"type": kind, "message": message}})
}

func geminiError(status int, _ string, message string) []byte {
	return mustJSON(map[string]any{"error": map[string]any{"code": status, "message": message, "status": googleStatus(status)}})
}

func googleStatus(status int) string {
	switch status {
	case http.StatusBadRequest, http.StatusUnprocessableEntity, http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType:
		return "INVALID_ARGUMENT"
	case http.StatusForbidden:
		return "PERMISSION_DENIED"
	case http.StatusConflict:
		return "ABORTED"
	case http.StatusNotImplemented:
		return "UNIMPLEMENTED"
	case http.StatusGatewayTimeout:
		return "DEADLINE_EXCEEDED"
	case http.StatusServiceUnavailable:
		return "UNAVAILABLE"
	}
	return "INTERNAL"
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte(`{"error":{"message":"llm-guard refused the request"}}`)
	}
	return b
}

// mediaType returns the parsed Content-Type media type, or "" when absent or
// unparseable (the engine treats that as non-JSON pass-through).
func mediaType(h http.Header) string {
	ct := h.Get("Content-Type")
	if ct == "" {
		return ""
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return ""
	}
	return strings.ToLower(mt)
}
