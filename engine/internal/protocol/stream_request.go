package protocol

import "github.com/andreeyka/llm-guard/engine/internal/domain"

const MaxTextStreamChannels = 256

// MaskedStreamSupport reports whether reversible streaming is supported and
// whether the request needs the format's tool or reasoning events.
func (d RequestDocument) MaskedStreamSupport(format domain.WireFormat) (supported, extended bool) {
	if d.object == nil {
		return false, false
	}
	if format == domain.WireFormatOpenAIResponses {
		return responsesStreamSupport(d.object)
	}
	root := d.object
	if format == domain.WireFormatGemini && root.field("request") != nil {
		inner, ok := root.field("request").(*jsonObject)
		if !ok {
			return false, false
		}
		for _, key := range []string{"tools", "functions", "function_call", "tool_choice", "contents"} {
			if root.field(key) != nil {
				return false, false
			}
		}
		root = inner
	}
	return supportsMaskedTextStream(format, root), validStreamFunctionTools(format, root.field("tools"))
}

func supportsMaskedTextStream(format domain.WireFormat, root *jsonObject) bool {
	if format == domain.WireFormatClaude {
		return true
	}
	if !validToolChoice(root.field("tool_choice")) {
		return false
	}
	for _, key := range []string{"functions", "function_call"} {
		if root.field(key) != nil {
			return false
		}
	}
	tools := root.field("tools")
	if tools != nil {
		if list, ok := jsonArrayItems(tools); !ok || (len(list) > 0 && !validStreamFunctionTools(format, tools)) {
			return false
		}
	}
	switch format {
	case domain.WireFormatOpenAIChat:
		return true
	case domain.WireFormatGemini:
		return supportsGeminiTextRequest(root)
	default:
		return false
	}
}

func validStreamFunctionTools(format domain.WireFormat, value any) bool {
	tools, ok := jsonArrayItems(value)
	if !ok || len(tools) == 0 || len(tools) > MaxTextStreamChannels {
		return false
	}
	names := make(map[string]struct{}, len(tools))
	for _, value := range tools {
		tool, ok := value.(*jsonObject)
		if !ok {
			return false
		}
		var definition *jsonObject
		switch format {
		case domain.WireFormatOpenAIChat:
			kind, _ := stringValue(tool.field("type"))
			definition, ok = tool.field(kind).(*jsonObject)
			if !ok || (kind != "function" && kind != "custom") {
				return false
			}
			if params := definition.field("parameters"); params != nil {
				if _, ok := params.(*jsonObject); !ok {
					return false
				}
			}
		case domain.WireFormatGemini:
			declarations := tool.field("functionDeclarations")
			if declarations == nil {
				declarations = tool.field("function_declarations")
			}
			if declarations != nil {
				definitions, ok := jsonArrayItems(declarations)
				if !ok || len(definitions) == 0 {
					return false
				}
				for _, d := range definitions {
					name, ok := geminiStreamToolName(object(d).field("name"))
					if !ok {
						return false
					}
					if _, dup := names[name]; dup {
						return false
					}
					names[name] = struct{}{}
				}
			}
			continue
		case domain.WireFormatClaude:
			if tool.field("type") != nil {
				return false
			}
			params, ok := tool.field("input_schema").(*jsonObject)
			if !ok {
				return false
			}
			if kind, _ := stringValue(params.field("type")); kind != "object" {
				return false
			}
			definition = tool
		default:
			return false
		}
		name, ok := streamToolName(definition.field("name"))
		if !ok {
			return false
		}
		if _, duplicate := names[name]; duplicate {
			return false
		}
		names[name] = struct{}{}
	}
	return true
}

func streamToolName(value any) (string, bool) {
	name, ok := stringValue(value)
	if !ok || len(name) == 0 || len(name) > 64 {
		return "", false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return "", false
		}
	}
	return name, true
}

func geminiStreamToolName(value any) (string, bool) {
	name, ok := stringValue(value)
	if !ok || len(name) == 0 || len(name) > 128 {
		return "", false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == ':') {
			return "", false
		}
	}
	return name, true
}

func supportsGeminiTextRequest(root *jsonObject) bool {
	for _, key := range []string{"cachedContent", "cached_content", "messages", "request"} {
		if root.field(key) != nil {
			return false
		}
	}
	for _, key := range []string{"generationConfig", "generation_config"} {
		if value := root.field(key); value != nil {
			config, ok := value.(*jsonObject)
			if !ok {
				return false
			}
			for field, option := range config.fields {
				switch field {
				case "candidateCount", "candidate_count":
					// The pinned translator emits index zero for every upstream choice.
					if count, ok := option.(*jsonNumber); !ok || count.String() != "1" {
						return false
					}
				case "temperature", "topP", "top_p", "topK", "top_k", "maxOutputTokens", "max_output_tokens",
					"stopSequences", "stop_sequences", "thinkingConfig", "thinking_config",
					"presencePenalty", "presence_penalty", "frequencyPenalty", "frequency_penalty",
					"seed", "responseModalities", "response_modalities",
					"responseMimeType", "response_mime_type",
					"responseSchema", "response_schema", "responseJsonSchema", "response_json_schema", "_responseJsonSchema",
					"mediaResolution", "media_resolution", "responseLogprobs", "response_logprobs", "logprobs":
				default:
					return false
				}
			}
		}
	}
	contents, ok := jsonArrayItems(root.field("contents"))
	if !ok || len(contents) == 0 {
		return false
	}
	for _, value := range contents {
		content, ok := value.(*jsonObject)
		if !ok || !isPlainGeminiContent(content) {
			return false
		}
		role, _ := stringValue(content.field("role"))
		if content.field("role") != nil && role != "user" && role != "model" && role != "function" {
			return false
		}
	}
	for _, key := range []string{"systemInstruction", "system_instruction"} {
		if value := root.field(key); value != nil {
			instruction, ok := value.(*jsonObject)
			if !ok || !isPlainGeminiContent(instruction) {
				return false
			}
		}
	}
	return true
}

func isPlainGeminiContent(content *jsonObject) bool {
	parts, ok := jsonArrayItems(content.field("parts"))
	if !ok || len(parts) == 0 {
		return false
	}
	for _, value := range parts {
		part, ok := value.(*jsonObject)
		if !ok {
			return false
		}
		if _, ok := stringValue(part.field("text")); ok {
			continue
		}
		known := false
		for _, key := range []string{
			"functionCall", "functionResponse", "function_call", "function_response",
			"inlineData", "inline_data", "fileData", "file_data",
			"executableCode", "executable_code", "codeExecutionResult", "code_execution_result",
		} {
			if object(part.field(key)) != nil {
				known = true
				break
			}
		}
		if !known {
			return false
		}
	}
	return true
}

// Tool choice selects a tool by structural name or type and carries no call arguments.
func validToolChoice(v any) bool {
	if v == nil {
		return true
	}
	if choice, ok := stringValue(v); ok {
		return choice == "none" || choice == "auto" || choice == "required"
	}
	_, ok := nonemptyString(object(v).field("type"))
	return ok
}
