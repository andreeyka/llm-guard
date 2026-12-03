package protocol

import (
	"maps"
	"slices"
	"strings"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// The format registries name every item and part type the request walker
// accepts. A text-bearing entry walks each place where the type carries text
// the model reads; a media or opaque entry declares that the type carries
// none (images, audio, files, encrypted reasoning, references). Unknown
// discriminators are refused; unlisted members are read whole, so no text
// bypasses the rules while Coverage claims Complete. Which text is
// sensitive is still decided by the YAML rules, not by these tables.

// partHandler walks one registered part or item and reports an edit.
type partHandler func(r *redaction, m map[string]any, path string) bool

// contentOf walks members holding text or a list of parts.
func contentOf(keys ...string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		changed := false
		for _, key := range keys {
			changed = r.contentField(m, key, path) || changed
		}
		return changed
	}
}

// argumentsOf walks members holding tool arguments as JSON values.
func argumentsOf(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		if m[key] == nil {
			return false
		}
		if _, null := m[key].(jsonNull); null {
			return false
		}
		if _, ok := m[key].(*jsonObject); !ok {
			r.invalid()
			return false
		}
		return r.argumentValues(m[key], joinPath(path, key))
	}
}

// encodedArgumentsOf walks members holding tool arguments as JSON text.
func encodedArgumentsOf(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		if m[key] == nil {
			return false
		}
		if _, null := m[key].(jsonNull); null {
			return false
		}
		return r.toolArguments(m[key], joinPath(path, key))
	}
}

// opaque is allowed only at positions explicitly declared by a shape.
func opaque(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		switch v := m[key].(type) {
		case nil, jsonNull:
		case *jsonString:
			if !encodedPayload(v.value) {
				r.invalid()
			}
		default:
			r.invalid()
		}
		return false
	}
}

// mediaPayload also accepts the data URL envelope used by uploaded files.
func mediaPayload(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		if v, ok := m[key].(*jsonString); ok {
			if prefix, ok := encodedDataURLHeader(v.value); ok {
				if prefix != "" {
					r.immutableText(prefix, joinPath(path, key))
				}
				return false
			}
		}
		return opaque(key)(r, m, path)
	}
}

// immutableText reads a value that cannot be rewritten without losing meaning.
func (r *redaction) immutableText(text, path string) {
	if r.restore != nil || r.err != nil || r.visit == nil {
		return
	}
	edits, err := r.visit(Field{Path: path, Text: text, Immutable: true})
	if err != nil {
		r.err = err
	} else if len(edits) > 0 {
		r.invalid()
	}
}
func optionString(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		switch v := m[key].(type) {
		case nil, jsonNull:
		case *jsonString:
			r.immutableText(v.value, joinPath(path, key))
		default:
			r.invalid()
		}
		return false
	}
}
func mediaURL(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		if v, ok := m[key].(*jsonString); ok && len(v.value) >= 5 && strings.EqualFold(v.value[:5], "data:") {
			if prefix, ok := encodedDataURLHeader(v.value); ok {
				if prefix != "" {
					r.immutableText(prefix, joinPath(path, key))
				}
			} else {
				r.invalid()
			}
			return false
		}
		return optionString(key)(r, m, path)
	}
}

// encodedPayload validates the standard and URL-safe base64 alphabets without
// allocating a decoded media buffer. Padding is optional, whitespace is not.
func encodedPayload(s string) bool {
	n := len(s)
	padding := 0
	for n > 0 && s[n-1] == '=' {
		n--
		padding++
	}
	if padding > 2 || n%4 == 1 || (padding > 0 && (len(s)%4 != 0 || padding != (4-n%4)%4)) {
		return false
	}
	standard, url := false, false
	for i := 0; i < n; i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '+' || c == '/':
			standard = true
		case c == '-' || c == '_':
			url = true
		default:
			return false
		}
	}
	return !(standard && url)
}

func encodedDataURL(s string) bool {
	_, ok := encodedDataURLHeader(s)
	return ok
}

func encodedDataURLHeader(s string) (string, bool) {
	if len(s) < 5 || !strings.EqualFold(s[:5], "data:") {
		return "", false
	}
	header, data, ok := strings.Cut(s[5:], ",")
	if !ok || len(header) < len(";base64") || !strings.EqualFold(header[len(header)-len(";base64"):], ";base64") {
		return "", false
	}
	prefix := header[:len(header)-len(";base64")]
	if prefix != "" && !parseMediaType(prefix, false) {
		return "", false
	}
	if !encodedPayload(data) {
		return "", false
	}
	return prefix, true
}

// mediaType checks a member holding an RFC 6838 MIME media type (type/subtype
// with an optional charset parameter). Null stands for an absent value.
func mediaType(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		switch v := m[key].(type) {
		case nil, jsonNull:
			return false
		case *jsonString:
			if !mimeTypeText(v.value) {
				r.invalid()
				return false
			}
			r.immutableText(v.value, joinPath(path, key))
		default:
			r.invalid()
		}
		return false
	}
}

func mimeTypeText(s string) bool {
	return parseMediaType(s, true)
}

func parseMediaType(s string, allowSpace bool) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	media, param, hasParam := strings.Cut(s, ";")
	typ, sub, ok := strings.Cut(media, "/")
	if !ok || !mimeToken(typ) || !mimeToken(sub) {
		return false
	}
	if !hasParam {
		return true
	}
	if allowSpace {
		for len(param) > 0 && param[0] == ' ' {
			param = param[1:]
		}
	}
	name, val, ok := strings.Cut(param, "=")
	return ok && strings.EqualFold(name, "charset") && charsetToken(val)
}

func isASCIIAlnum(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}

func mimeToken(s string) bool {
	if len(s) == 0 || len(s) > 127 || !isASCIIAlnum(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !isASCIIAlnum(c) && c != '.' && c != '_' && c != '+' && c != '-' {
			return false
		}
	}
	return true
}

func charsetToken(s string) bool {
	if len(s) == 0 || len(s) > 64 || !isASCIIAlnum(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !isASCIIAlnum(c) && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

var imageURLShape = shape{"url": mediaURL("url"), "detail": token("detail")}
var audioDataShape = shape{"data": opaque("data"), "format": token("format")}
var fileShape = shape{"file_id": identifierOf("file_id"), "file_data": mediaPayload("file_data"), "filename": stringOf("filename")}
var inlineDataShape = shape{"data": opaque("data"), "mimeType": mediaType("mimeType"), "mime_type": mediaType("mime_type")}
var fileDataShape = shape{"fileUri": mediaURL("fileUri"), "file_uri": mediaURL("file_uri"), "mimeType": mediaType("mimeType"), "mime_type": mediaType("mime_type")}
var screenshotShape = shape{"type": token("type"), "image_url": mediaURL("image_url"), "file_id": identifierOf("file_id")}
var citationShape = shape{"type": token("type"), "cited_text": stringOf("cited_text"), "document_title": stringOf("document_title"), "title": stringOf("title"), "url": mediaURL("url"), "encrypted_index": opaque("encrypted_index"), "document_index": scalar("document_index"), "start_char_index": scalar("start_char_index"), "end_char_index": scalar("end_char_index"), "start_page_number": scalar("start_page_number"), "end_page_number": scalar("end_page_number"), "start_block_index": scalar("start_block_index"), "end_block_index": scalar("end_block_index"), "search_result_index": scalar("search_result_index")}
var searchResultShape = shape{"type": token("type"), "url": mediaURL("url"), "title": stringOf("title"), "page_age": optionString("page_age"), "encrypted_content": opaque("encrypted_content")}

func searchResultsOf(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		if _, ok := m[key].(*jsonArray); ok {
			return listOf(key, searchResultShape)(r, m, path)
		}
		return objectOf(key, shape{"type": token("type"), "error_code": token("error_code")})(r, m, path)
	}
}

// partRegistry holds the closed shapes selected by each format's type.
var partRegistry map[domain.WireFormat]map[string]shape

func init() {
	chatMessageShape = shape{"role": token("role"), "content": contentOf("content"), "name": stringOf("name"), "refusal": stringOf("refusal"), "function_call": objectOf("function_call", chatFunctionCall), "tool_calls": listHandler("tool_calls", (*redaction).chatToolCall), "tool_call_id": identifierOf("tool_call_id"), "audio": token("audio")}
	claudeMessageShape = shape{"role": token("role"), "content": contentOf("content")}
	geminiContent = shape{"role": token("role"), "parts": listHandler("parts", (*redaction).part)}
	partRegistry = formatParts()
}

func formatParts() map[domain.WireFormat]map[string]shape {
	base := shape{"type": token("type"), "cache_control": token("cache_control")}
	part := func(s shape) shape { return extended(base, s) }
	tool := part(shape{"id": identifierOf("id"), "name": token("name"), "input": requiredArguments("input")})
	result := part(shape{"tool_use_id": identifierOf("tool_use_id"), "is_error": scalar("is_error"), "content": contentOf("content")})
	return map[domain.WireFormat]map[string]shape{
		domain.WireFormatOpenAIChat: {
			"text": part(shape{"text": stringOf("text")}), "refusal": part(shape{"refusal": stringOf("refusal")}),
			"image_url": part(shape{"image_url": objectOf("image_url", imageURLShape)}), "input_audio": part(shape{"input_audio": objectOf("input_audio", audioDataShape)}), "file": part(shape{"file": objectOf("file", fileShape)}),
		},
		domain.WireFormatOpenAIResponses: {
			"input_text": part(shape{"text": stringOf("text")}), "output_text": part(shape{"text": stringOf("text")}),
			"summary_text": part(shape{"text": stringOf("text")}), "reasoning_text": part(shape{"text": stringOf("text")}), "refusal": part(shape{"refusal": stringOf("refusal")}),
			"input_image": part(shape{"image_url": mediaURL("image_url"), "file_id": identifierOf("file_id"), "detail": token("detail")}),
			"input_file":  part(shape{"file_id": identifierOf("file_id"), "file_data": mediaPayload("file_data"), "file_url": mediaURL("file_url"), "filename": stringOf("filename")}),
			"input_audio": part(shape{"input_audio": objectOf("input_audio", audioDataShape), "data": opaque("data"), "format": token("format")}),
		},
		domain.WireFormatClaude: {
			"text": part(shape{"text": stringOf("text"), "citations": listOf("citations", citationShape)}), "thinking": part(shape{"thinking": stringOf("thinking"), "signature": opaque("signature")}),
			"redacted_thinking": part(shape{"data": opaque("data")}), "image": part(shape{"source": objectHandler("source", (*redaction).documentSource)}),
			"container_upload": part(shape{"file_id": identifierOf("file_id")}),
			"tool_use":         tool, "server_tool_use": tool, "mcp_tool_use": extended(tool, shape{"server_name": token("server_name")}),
			"tool_result": result, "mcp_tool_result": result,
			"document":               part(shape{"title": stringOf("title"), "context": stringOf("context"), "source": objectHandler("source", (*redaction).documentSource)}),
			"search_result":          part(shape{"title": stringOf("title"), "source": stringOf("source"), "content": contentOf("content")}),
			"web_search_tool_result": part(shape{"tool_use_id": identifierOf("tool_use_id"), "url": mediaURL("url"), "content": searchResultsOf("content")}),
		},
	}
}

// requiredArguments walks a tool input that must be a JSON object.
func requiredArguments(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		if _, ok := m[key].(*jsonObject); !ok {
			r.invalid()
			return false
		}
		return r.argumentValues(m[key], joinPath(path, key))
	}
}

var documentSources = map[string]shape{
	"text":    {"type": token("type"), "media_type": mediaType("media_type"), "data": stringOf("data")},
	"content": {"type": token("type"), "content": contentOf("content")},
	"base64":  {"type": token("type"), "media_type": mediaType("media_type"), "data": opaque("data")},
	"url":     {"type": token("type"), "url": mediaURL("url")},
	"file":    {"type": token("type"), "file_id": identifierOf("file_id")},
}

func (r *redaction) documentSource(o *jsonObject, p string) bool {
	s, ok := documentSources[str(o.field("type"))]
	if !ok {
		if r.restore != nil {
			return r.readWholeValue(o, p, "")
		}
		r.invalid()
		return false
	}
	return r.object(s, o, p)
}

// geminiMembers is a closed union; each object alternative has a shape.
var geminiObjectShapes = map[string]shape{
	"functionCall":          {"name": token("name"), "id": identifierOf("id"), "args": argumentsOf("args")},
	"function_call":         {"name": token("name"), "id": identifierOf("id"), "args": argumentsOf("args")},
	"functionResponse":      {"name": token("name"), "id": identifierOf("id"), "response": argumentsOf("response")},
	"function_response":     {"name": token("name"), "id": identifierOf("id"), "response": argumentsOf("response")},
	"executableCode":        {"language": token("language"), "code": stringOf("code")},
	"executable_code":       {"language": token("language"), "code": stringOf("code")},
	"codeExecutionResult":   {"outcome": token("outcome"), "output": stringOf("output")},
	"code_execution_result": {"outcome": token("outcome"), "output": stringOf("output")},
}
var geminiMembers = geminiUnion()

func geminiUnion() map[string]partHandler {
	members := map[string]partHandler{
		"text": stringOf("text"), "inlineData": objectOf("inlineData", inlineDataShape), "inline_data": objectOf("inline_data", inlineDataShape), "fileData": objectOf("fileData", fileDataShape), "file_data": objectOf("file_data", fileDataShape),
		"videoMetadata": token("videoMetadata"), "video_metadata": token("video_metadata"), "thought": scalar("thought"),
		"thoughtSignature": opaque("thoughtSignature"), "thought_signature": opaque("thought_signature"), "partMetadata": readWhole("partMetadata"), "part_metadata": readWhole("part_metadata"),
	}
	for name, s := range geminiObjectShapes {
		members[name] = objectOf(name, s)
	}
	return members
}

func (r *redaction) geminiPart(o *jsonObject, path string) bool {
	for _, key := range o.keys {
		if _, ok := geminiMembers[key]; !ok {
			if r.restore != nil {
				// Known alternatives retain their declared opaque positions.
				return r.object(geminiMembers, o, path)
			}
			r.invalid()
			return false
		}
	}
	return r.object(geminiMembers, o, path)
}

// requestMembers holds one closed shape per request format. Conversation
// members use the same constructors, but are visited in cache evaluation order.
var requestMembers map[domain.WireFormat]shape

func init() { requestMembers = requestMemberRegistry() }

func requestMemberRegistry() map[domain.WireFormat]shape {
	return map[domain.WireFormat]shape{
		domain.WireFormatOpenAIResponses: {
			"input": itemsOf("input"), "instructions": contentOf("instructions"), "tools": toolsOf("tools"), "text": responsesText,
			// The items of a conversation (POST /v1/conversations and its
			// /items) are input items.
			"items": itemsOf("items"),

			"metadata":          stringMapOf("metadata"),
			"client_metadata":   readWhole("client_metadata"),
			"user":              stringOf("user"),
			"safety_identifier": stringOf("safety_identifier"),
			"prompt_cache_key":  stringOf("prompt_cache_key"),
			"prompt":            promptOf("prompt"),

			"previous_response_id": identifierOf("previous_response_id"),
			"conversation":         conversationOf("conversation"),

			"model": token("model"), "stream": scalar("stream"), "store": scalar("store"), "background": scalar("background"), "include": token("include"),
			"max_output_tokens": scalar("max_output_tokens"), "max_tool_calls": scalar("max_tool_calls"), "parallel_tool_calls": scalar("parallel_tool_calls"),
			"prompt_cache_retention": token("prompt_cache_retention"), "reasoning": token("reasoning"), "service_tier": token("service_tier"), "stream_options": token("stream_options"),
			"temperature": scalar("temperature"), "tool_choice": token("tool_choice"), "top_logprobs": scalar("top_logprobs"), "top_p": scalar("top_p"), "truncation": token("truncation"),
		},
		domain.WireFormatOpenAIChat: {
			"messages": itemsOf("messages"), "tools": toolsOf("tools"),

			// Legacy completions (prompt, suffix) and embeddings (input) share
			// the members of this format.
			"prompt": promptTextOf("prompt"),
			"suffix": stringOf("suffix"),
			"input":  promptTextOf("input"),
			"echo":   scalar("echo"), "best_of": scalar("best_of"), "dimensions": scalar("dimensions"), "encoding_format": token("encoding_format"),

			"metadata":           stringMapOf("metadata"),
			"user":               stringOf("user"),
			"safety_identifier":  stringOf("safety_identifier"),
			"prompt_cache_key":   stringOf("prompt_cache_key"),
			"stop":               stopOf("stop"),
			"prediction":         predictionOf("prediction"),
			"web_search_options": readWhole("web_search_options"),
			"response_format":    outputFormatOf("response_format", chatOutputShape),
			"functions":          listOf("functions", functionToolShape),

			"model": token("model"), "audio": token("audio"), "frequency_penalty": scalar("frequency_penalty"), "function_call": token("function_call"), "logit_bias": token("logit_bias"),
			"logprobs": scalar("logprobs"), "max_completion_tokens": scalar("max_completion_tokens"), "max_tokens": scalar("max_tokens"), "modalities": token("modalities"), "n": scalar("n"),
			"parallel_tool_calls": scalar("parallel_tool_calls"), "presence_penalty": scalar("presence_penalty"), "prompt_cache_retention": token("prompt_cache_retention"),
			"reasoning_effort": token("reasoning_effort"), "seed": scalar("seed"), "service_tier": token("service_tier"), "store": scalar("store"), "stream": scalar("stream"),
			"stream_options": token("stream_options"), "temperature": scalar("temperature"), "tool_choice": token("tool_choice"), "top_logprobs": scalar("top_logprobs"),
			"top_p": scalar("top_p"), "verbosity": token("verbosity"),
		},
		domain.WireFormatClaude: {
			"messages": itemsOf("messages"), "system": contentOf("system"), "tools": toolsOf("tools"),

			"metadata":       stringMapOf("metadata"),
			"stop_sequences": stopOf("stop_sequences"),
			"mcp_servers":    exceptCredentials(readWhole("mcp_servers")),
			"output_format":  objectOf("output_format", outputFormatShape),
			"output_config":  objectOf("output_config", outputConfigShape),

			"container": token("container"),
			"thread":    token("thread"),

			"model": token("model"), "max_tokens": scalar("max_tokens"), "stream": scalar("stream"), "temperature": scalar("temperature"), "top_k": scalar("top_k"),
			"top_p": scalar("top_p"), "tool_choice": token("tool_choice"), "thinking": token("thinking"), "service_tier": token("service_tier"),
			"context_management": token("context_management"), "cache_control": token("cache_control"), "inference_geo": token("inference_geo"), "anthropic_version": token("anthropic_version"),
		},
		domain.WireFormatGemini: geminiRequestMembers(),
	}
}

// geminiRequestMembers lists the top-level members of a Gemini or Vertex AI request in both
// spellings the JSON mapping of its protocol accepts.
func geminiRequestMembers() map[string]partHandler {
	m := map[string]partHandler{"contents": itemsOf("contents"), "tools": toolsOf("tools"), "model": token("model"), "title": stringOf("title"), "project": identifierOf("project")}
	for _, names := range [][2]string{
		{"systemInstruction", "system_instruction"}, {"generationConfig", "generation_config"},
		{"cachedContent", "cached_content"}, {"labels", "labels"}, {"toolConfig", "tool_config"},
		{"safetySettings", "safety_settings"}, {"modelArmorConfig", "model_armor_config"},
		{"content", "content"},
		{"taskType", "task_type"}, {"outputDimensionality", "output_dimensionality"},
		{"userAgent", "user_agent"}, {"requestType", "request_type"},
		{"requestId", "request_id"}, {"sessionId", "session_id"},
	} {
		for _, name := range names {
			switch names[0] {
			case "systemInstruction":
				m[name] = contentItemOf(name)
			case "generationConfig":
				m[name] = generationConfigOf(name)
			case "cachedContent", "requestId", "sessionId":
				m[name] = identifierOf(name)
			case "userAgent":
				m[name] = optionString(name)
			case "labels":
				m[name] = stringMapOf(name)
			case "toolConfig":
				m[name] = objectOf(name, geminiToolConfig)
			case "outputDimensionality":
				m[name] = scalar(name)
			case "modelArmorConfig":
				m[name] = token(name)
			case "content":
				// embedContent embeds one content.
				m[name] = contentItemOf(name)
			default:
				m[name] = token(name)
			}
		}
	}
	for names, list := range nestedRequests[domain.WireFormatGemini] {
		for name := range strings.SplitSeq(names, "|") {
			if list {
				m[name] = nestedRequestList(name)
			} else {
				m[name] = nestedRequest(name)
			}
		}
	}

	return m
}

// promptTextOf reads a legacy completion prompt or an embedding input: one
// string or a list of strings. Token arrays carry text the rules cannot
// read, so they are refused.
func promptTextOf(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		switch v := m[key].(type) {
		case jsonNull:
			return false
		case *jsonString:
			return r.text(v, joinPath(path, key))
		case *jsonArray:
			changed := false
			for i, item := range v.items {
				s, ok := item.(*jsonString)
				if !ok {
					r.invalid()
					return false
				}
				changed = r.text(s, indexPath(joinPath(path, key), i)) || changed
			}
			return changed
		}
		r.invalid()
		return false
	}
}

// nestedRequest walks a whole request of the enclosing format.
func nestedRequest(key string) partHandler { return objectHandler(key, (*redaction).payload) }

// nestedRequestList walks a list of requests of the enclosing format.
func nestedRequestList(key string) partHandler { return listHandler(key, (*redaction).payload) }

// contentItemOf walks one conversation entry, including system instructions.
func contentItemOf(key string) partHandler { return objectHandler(key, (*redaction).item) }

// generationConfigOf uses the same closed shape for both wire spellings.
func generationConfigOf(key string) partHandler { return objectOf(key, generationConfig) }

// members visits non-conversation members in stable key order.
func (r *redaction) members(o *jsonObject, path string) bool {
	registry, ok := requestMembers[r.format]
	if !ok {
		return false
	}
	changed := false
	for _, key := range slices.Sorted(maps.Keys(o.fields)) {
		if slices.Contains(conversationOrder[r.format], key) {
			continue
		}
		h, listed := registry[key]
		if listed {
			r.immutableText(key, memberPath(joinPath(path, key)))
		}
		if !listed {
			{
				for i, k := range o.keys {
					if k == key {
						changed = r.text(o.names[i], memberPath(joinPath(path, key))) || changed
						break
					}
				}
			}
			h = readWhole(key)
		}
		changed = h(r, o.fields, path) || changed
	}
	return changed
}

func itemsOf(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool { return r.itemsField(m, key, path) }
}

// Tool declarations share the same closed forms as other request objects.
// Hosted tools declare only stable syntax; their evolving payload is read whole.
var functionToolShape = shape{
	"type": token("type"), "name": token("name"), "description": stringOf("description"),
	"parameters": schemaOf("parameters"), "strict": scalar("strict"),
}
var customToolShape = shape{
	"type": token("type"), "name": token("name"), "description": stringOf("description"), "format": readWhole("format"),
}
var claudeToolShape = shape{
	"type": token("type"), "name": token("name"), "description": stringOf("description"),
	"input_schema": schemaOf("input_schema"), "cache_control": token("cache_control"),
}
var mcpDeclarationShape = shape{
	"name": token("name"), "description": stringOf("description"),
	"input_schema": schemaOf("input_schema"), "inputSchema": schemaOf("inputSchema"),
	"annotations": readWhole("annotations"),
}
var hostedToolShape = shape{
	"type": token("type"), "name": token("name"),
	"cache_control": token("cache_control"), "max_uses": scalar("max_uses"),
}
var mcpToolShape = shape{
	"type": token("type"), "server_label": token("server_label"), "connector_id": identifierOf("connector_id"),
	"server_url": optionString("server_url"), "require_approval": readWhole("require_approval"), "allowed_tools": readWhole("allowed_tools"),
}
var geminiFunctionShape = shape{
	"name": token("name"), "description": stringOf("description"), "behavior": token("behavior"),
	"parameters": schemaOf("parameters"), "parametersJsonSchema": schemaOf("parametersJsonSchema"), "parameters_json_schema": schemaOf("parameters_json_schema"),
	"response": schemaOf("response"), "responseJsonSchema": schemaOf("responseJsonSchema"), "response_json_schema": schemaOf("response_json_schema"),
}
var geminiExternalAPIShape = shape{"endpoint": optionString("endpoint")}
var geminiRetrievalShape = shape{
	"externalApi":  objectOf("externalApi", geminiExternalAPIShape),
	"external_api": objectOf("external_api", geminiExternalAPIShape),
}
var geminiToolShape = shape{
	"functionDeclarations":  listOf("functionDeclarations", geminiFunctionShape),
	"function_declarations": listOf("function_declarations", geminiFunctionShape),
	"retrieval":             objectOf("retrieval", geminiRetrievalShape),
}
var outputFormatShape = shape{
	"type": token("type"), "name": token("name"), "description": stringOf("description"), "schema": schemaOf("schema"), "strict": scalar("strict"),
}
var chatOutputShape = shape{"type": token("type"), "json_schema": objectOf("json_schema", outputFormatShape)}
var outputConfigShape = shape{"format": objectOf("format", outputFormatShape), "type": token("type"), "schema": schemaOf("schema")}
var formatSyntaxShape = shape{"type": token("type")}
var responsesTextShape = shape{"format": outputFormatOf("format", outputFormatShape), "verbosity": token("verbosity")}

// Only json_schema declares schema/name syntax; other formats read extensions
// whole, even if an extension happens to reuse one of those member names.
func outputFormatOf(key string, schemaShape shape) partHandler {
	return objectHandler(key, func(r *redaction, o *jsonObject, path string) bool {
		s := formatSyntaxShape
		if str(o.field("type")) == "json_schema" {
			s = schemaShape
		}
		return r.object(s, o, path)
	})
}

var toolShapes = map[domain.WireFormat]map[string]shape{
	domain.WireFormatOpenAIChat: {
		"function": {"type": token("type"), "function": objectOf("function", functionToolShape)},
		"custom":   {"type": token("type"), "custom": objectOf("custom", customToolShape)},
	},
	domain.WireFormatOpenAIResponses: {"function": functionToolShape, "custom": customToolShape, "mcp": mcpToolShape},
	domain.WireFormatClaude:          {"": claudeToolShape, "custom": claudeToolShape},
}

// Versioned Claude server types form families; no payload fields are exempted.
var claudeHostedToolPrefixes = []string{"web_search_", "web_fetch_", "bash_", "text_editor_", "computer_", "code_execution_", "memory_"}

func init() {
	toolShapes[domain.WireFormatOpenAIResponses]["namespace"] = shape{
		"type": token("type"), "name": token("name"), "description": stringOf("description"),
		"tools": listHandler("tools", (*redaction).tool),
	}
	for _, typ := range []string{"web_search", "web_search_preview", "web_search_preview_2025_03_11", "file_search", "code_interpreter", "image_generation", "computer_use_preview", "local_shell", "shell", "apply_patch"} {
		toolShapes[domain.WireFormatOpenAIResponses][typ] = hostedToolShape
	}
}

// toolsOf walks request-level declarations, where providerCredentials applies.
// Conversation additional_tools uses the same tool shapes without that exemption.
func toolsOf(key string) partHandler {
	return exceptCredentials(listHandler(key, (*redaction).tool))
}

func (r *redaction) tool(o *jsonObject, path string) bool {
	if r.format == domain.WireFormatGemini {
		return r.object(geminiToolShape, o, path)
	}
	typ := str(o.field("type"))
	if r.format == domain.WireFormatClaude {
		for _, prefix := range claudeHostedToolPrefixes {
			if strings.HasPrefix(typ, prefix) {
				return r.object(hostedToolShape, o, path)
			}
		}
	}
	if s, ok := toolShapes[r.format][typ]; ok {
		return r.object(s, o, path)
	}
	return r.readWholeValue(o, path, "")
}

func responsesText(r *redaction, m map[string]any, path string) bool {
	return objectOf("text", responsesTextShape)(r, m, path)
}

// stringOf reads a member holding one string; null stands for none.
func stringOf(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		if _, null := m[key].(jsonNull); null {
			return false
		}
		return r.stringField(m, key, joinPath(path, key))
	}
}

// exceptCredentials reads a member with h but leaves its provider
// credentials (providerCredentials) unread: they reach the provider as is.
func exceptCredentials(h partHandler) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		if r.restore != nil {
			return h(r, m, path)
		}
		saved := r.skip
		for key := range m {
			for _, n := range credentialNodes(r.format, providerCredentials[r.format], key, m[key]) {
				if r.skip == nil {
					r.skip = map[*jsonString]bool{}
				}
				r.skip[n] = true
			}
		}
		defer func() { r.skip = saved }()
		return h(r, m, path)
	}
}

// readWhole reads keys, string values and coordinate structures. The key
// index supplies original key nodes to fieldWalker without rewriting JSON.
func readWhole(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		return r.readWholeValue(m[key], joinPath(path, key), key)
	}
}
func (r *redaction) readWholeValue(value any, path, key string) bool {
	if r.err != nil {
		return false
	}
	names := map[string]*jsonString{}
	var collect func(any, string)
	collect = func(v any, p string) {
		switch v := v.(type) {
		case *jsonObject:
			for i, k := range v.keys {
				at := joinPath(p, k)
				names[at] = v.names[i]
				collect(v.fields[k], at)
			}
		case *jsonArray:
			for i, item := range v.items {
				collect(item, indexPath(p, i))
			}
		}
	}
	collect(value, path)
	before := len(r.edits)
	r.err = (fieldWalker{
		text: func(n *jsonString, f Field) error {
			if !r.skip[n] {
				return r.field(n, f)
			}
			return nil
		},
		structure: func(f Field) error {
			return r.structure(f)
		},
		member: func(p, k string) error {
			if n := names[p]; n != nil {
				r.text(n, memberPath(p))
			}
			return r.err
		},
	}).walk(value, path, key)
	return len(r.edits) > before
}

// identifierOf checks a member holding a reference: a token of letters,
// digits and . _ : - / of at most 256 bytes. It is never rewritten.
func identifierOf(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		switch v := m[key].(type) {
		case nil, jsonNull:
			return false
		default:
			if !identifier(v) {
				r.invalid()
				return false
			}
		}
		r.immutableText(str(m[key]), joinPath(path, key))
		return false
	}
}

func identifier(v any) bool {
	s, ok := stringValue(v)
	return ok && identifierText(s)
}
func identifierText(s string) bool {
	return s != "" && len(s) <= 256 && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-/") == ""
}

// conversationOf checks a Responses conversation: an identifier or an
// object whose only member is its id.
func conversationOf(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		switch v := m[key].(type) {
		case jsonNull:
		case *jsonObject:
			if len(v.keys) != 1 || !identifier(v.field("id")) {
				r.invalid()
			}
		default:
			if !identifier(v) {
				r.invalid()
			}
		}
		r.immutableValue(m[key], joinPath(path, key))
		return false
	}
}

// promptOf walks a Responses prompt template reference: its id and version
// are references, every variable is text or an input part.
func promptOf(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		path = joinPath(path, key)
		prompt, ok := m[key].(*jsonObject)
		if !ok {
			if _, null := m[key].(jsonNull); !null {
				r.invalid()
			}
			return false
		}
		changed := false
		for _, name := range prompt.keys {
			r.immutableText(name, memberPath(joinPath(path, name)))
			switch value := prompt.fields[name]; name {
			case "id":
				if !identifier(value) {
					r.invalid()
				}
				r.immutableValue(value, joinPath(path, name))
			case "version":
				if _, null := value.(jsonNull); !null && !identifier(value) {
					r.invalid()
				}
				r.immutableValue(value, joinPath(path, name))
			case "variables":
				changed = r.promptVariables(value, joinPath(path, name)) || changed
			default:
				r.invalid()
			}
		}
		return changed
	}
}

func (r *redaction) promptVariables(v any, path string) bool {
	vars, ok := v.(*jsonObject)
	if !ok {
		if _, null := v.(jsonNull); !null {
			r.invalid()
		}
		return false
	}
	changed := false
	for _, name := range vars.keys {
		p := joinPath(path, name)
		r.immutableText(name, memberPath(p))
		switch value := vars.fields[name].(type) {
		case *jsonString:
			changed = r.text(value, p) || changed
		case *jsonObject:
			changed = r.part(value, p) || changed
		default:
			r.invalid()
		}
	}
	return changed
}

// stopOf reads Chat stop sequences: one string or a list of strings.
func stopOf(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		path = joinPath(path, key)
		switch v := m[key].(type) {
		case jsonNull:
			return false
		case *jsonString:
			return r.text(v, path)
		case *jsonArray:
			changed := false
			for i, item := range v.items {
				s, ok := item.(*jsonString)
				if !ok {
					r.invalid()
					return false
				}
				changed = r.text(s, indexPath(path, i)) || changed
			}
			return changed
		}
		r.invalid()
		return false
	}
}

// predictionOf reads Chat predicted output: text or a list of text parts.
func predictionOf(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		switch v := m[key].(type) {
		case jsonNull:
			return false
		case *jsonObject:
			if typ, _ := stringValue(v.field("type")); typ != "content" || len(v.keys) != 2 || v.field("content") == nil {
				r.invalid()
				return false
			}
			r.immutableText("type", memberPath(joinPath(joinPath(path, key), "type")))
			r.immutableValue(v.field("type"), joinPath(joinPath(path, key), "type"))
			r.immutableText("content", memberPath(joinPath(joinPath(path, key), "content")))
			return r.contentField(v.fields, "content", joinPath(path, key))
		}
		r.invalid()
		return false
	}
}

// stringMapOf walks a member holding an object of string values, such as
// OpenAI metadata: the provider keeps the keys as well as the values, so
// both are read. Null stands for no map.
func stringMapOf(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		path = joinPath(path, key)
		switch v := m[key].(type) {
		case jsonNull:
			return false
		case *jsonObject:
			changed := false
			for i, name := range v.keys {
				changed = r.text(v.names[i], memberPath(joinPath(path, name))) || changed
				changed = r.stringField(v.fields, name, joinPath(path, name)) || changed
				if _, ok := v.fields[name].(*jsonString); !ok {
					r.invalid()
				}
			}
			return changed
		}
		r.invalid()
		return false
	}
}

// responsesItems is the registry of OpenAI Responses input item types. An
// item without type is an input message.
var responsesItems map[string]shape

func init() {
	message := extended(hostedCall, shape{"role": token("role"), "content": contentOf("content")})
	responsesItems = map[string]shape{
		"": message, "message": message,
		"function_call":           extended(hostedCall, shape{"arguments": encodedArgumentsOf("arguments")}),
		"function_call_output":    extended(hostedCall, shape{"output": contentOf("output")}),
		"custom_tool_call":        extended(hostedCall, shape{"input": stringOf("input")}),
		"custom_tool_call_output": extended(hostedCall, shape{"output": contentOf("output")}),
		"reasoning":               extended(hostedCall, shape{"summary": contentOf("summary"), "content": contentOf("content"), "encrypted_content": opaque("encrypted_content")}),
		"mcp_call":                extended(hostedCall, shape{"arguments": encodedArgumentsOf("arguments")}),
		"mcp_approval_request":    extended(hostedCall, shape{"arguments": encodedArgumentsOf("arguments")}),
		"mcp_approval_response":   extended(hostedCall, shape{"approve": scalar("approve"), "reason": stringOf("reason")}),
		"mcp_list_tools":          extended(hostedCall, shape{"tools": listOf("tools", mcpDeclarationShape), "error": stringOf("error")}),
		"additional_tools":        extended(hostedCall, shape{"role": token("role"), "tools": listHandler("tools", (*redaction).tool)}),
		"image_generation_call":   extended(hostedCall, shape{"result": opaque("result")}),
		"computer_call_output":    extended(hostedCall, shape{"output": objectOf("output", screenshotShape)}),
		"item_reference":          hostedCall, "compaction": extended(hostedCall, shape{"encrypted_content": opaque("encrypted_content")}),
		"configuration_update": extended(hostedCall, shape{"reasoning": token("reasoning")}),
	}
	for _, typ := range []string{"web_search_call", "computer_call", "local_shell_call", "local_shell_call_output", "shell_call", "shell_call_output", "apply_patch_call", "apply_patch_call_output", "file_search_call", "code_interpreter_call"} {
		responsesItems[typ] = hostedCall
	}
}

// shape declares every syntactic member of an object. Unlisted members
// are model data, read whole, including their keys and structures.
type shape map[string]partHandler

func (r *redaction) object(s shape, o *jsonObject, path string) bool {
	changed := false
	for i, key := range o.keys {
		h, listed := s[key]
		if listed {
			r.immutableText(key, memberPath(joinPath(path, key)))
		}
		if !listed {
			changed = r.text(o.names[i], memberPath(joinPath(path, key))) || changed
			h = readWhole(key)
		}
		if h != nil {
			changed = h(r, o.fields, path) || changed
		}
	}
	return changed
}

func objectOf(key string, s shape) partHandler {
	return objectHandler(key, func(r *redaction, o *jsonObject, p string) bool { return r.object(s, o, p) })
}
func objectHandler(key string, h func(*redaction, *jsonObject, string) bool) partHandler {
	return func(r *redaction, m map[string]any, p string) bool {
		switch v := m[key].(type) {
		case nil, jsonNull:
			return false
		case *jsonObject:
			return h(r, v, joinPath(p, key))
		default:
			r.invalid()
			return false
		}
	}
}
func listOf(key string, s shape) partHandler {
	return listHandler(key, func(r *redaction, o *jsonObject, p string) bool { return r.object(s, o, p) })
}
func listHandler(key string, h func(*redaction, *jsonObject, string) bool) partHandler {
	return func(r *redaction, m map[string]any, p string) bool {
		switch v := m[key].(type) {
		case nil, jsonNull:
			return false
		case *jsonArray:
			changed := false
			for i, item := range v.items {
				o, ok := item.(*jsonObject)
				if !ok {
					r.invalid()
					continue
				}
				changed = h(r, o, indexPath(joinPath(p, key), i)) || changed
			}
			return changed
		default:
			r.invalid()
			return false
		}
	}
}
func scalar(key string) partHandler {
	return func(r *redaction, m map[string]any, _ string) bool {
		switch m[key].(type) {
		case nil, jsonNull, bool, *jsonNumber:
		default:
			r.invalid()
		}
		return false
	}
}
func token(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		if !tokenValue(m[key]) {
			r.invalid()
			return false
		}
		r.immutableValue(m[key], joinPath(path, key))
		return false
	}
}

// immutableValue reads every string and key without changing protocol syntax.
func (r *redaction) immutableValue(v any, path string) {
	if r.err != nil {
		return
	}
	switch v := v.(type) {
	case *jsonString:
		r.immutableText(v.value, path)
	case *jsonObject:
		for _, key := range v.keys {
			p := joinPath(path, key)
			r.immutableText(key, memberPath(p))
			r.immutableValue(v.fields[key], p)
		}
	case *jsonArray:
		for i, item := range v.items {
			r.immutableValue(item, indexPath(path, i))
		}
	}
}
func tokenValue(v any) bool {
	switch v := v.(type) {
	case nil, jsonNull, bool, *jsonNumber:
		return true
	case *jsonString:
		return identifier(v)
	case *jsonArray:
		for _, x := range v.items {
			if !tokenValue(x) {
				return false
			}
		}
		return true
	case *jsonObject:
		for i, k := range v.keys {
			if !identifier(v.names[i]) || !tokenValue(v.fields[k]) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

var chatFunctionCall = shape{"name": token("name"), "arguments": encodedArgumentsOf("arguments")}
var chatCustomCall = shape{"name": token("name"), "input": stringOf("input")}
var chatToolCalls = map[string]shape{
	"function": {"id": identifierOf("id"), "type": token("type"), "function": objectOf("function", chatFunctionCall)},
	"custom":   {"id": identifierOf("id"), "type": token("type"), "custom": objectOf("custom", chatCustomCall)},
}
var chatMessageShape shape
var claudeMessageShape shape
var geminiContent shape
var geminiToolConfig = shape{"functionCallingConfig": token("functionCallingConfig"), "function_calling_config": token("function_calling_config")}
var prebuiltVoiceShape = shape{"voiceName": optionString("voiceName"), "voice_name": optionString("voice_name")}
var voiceConfigShape = shape{"prebuiltVoiceConfig": objectOf("prebuiltVoiceConfig", prebuiltVoiceShape), "prebuilt_voice_config": objectOf("prebuilt_voice_config", prebuiltVoiceShape)}
var speakerVoiceShape = shape{"speaker": optionString("speaker"), "voiceConfig": objectOf("voiceConfig", voiceConfigShape), "voice_config": objectOf("voice_config", voiceConfigShape)}
var multiSpeakerShape = shape{"speakerVoiceConfigs": listOf("speakerVoiceConfigs", speakerVoiceShape), "speaker_voice_configs": listOf("speaker_voice_configs", speakerVoiceShape)}
var speechConfigShape = shape{"voiceConfig": objectOf("voiceConfig", voiceConfigShape), "voice_config": objectOf("voice_config", voiceConfigShape), "multiSpeakerVoiceConfig": objectOf("multiSpeakerVoiceConfig", multiSpeakerShape), "multi_speaker_voice_config": objectOf("multi_speaker_voice_config", multiSpeakerShape), "languageCode": token("languageCode"), "language_code": token("language_code")}
var generationConfig = generationShape()

func generationShape() shape {
	s := shape{}
	for _, key := range []string{"stopSequences", "stop_sequences"} {
		s[key] = stopOf(key)
	}
	for _, key := range []string{"responseSchema", "response_schema", "responseJsonSchema", "response_json_schema", "_responseJsonSchema"} {
		s[key] = schemaOf(key)
	}
	for _, key := range []string{"temperature", "topP", "top_p", "topK", "top_k", "candidateCount", "candidate_count", "maxOutputTokens", "max_output_tokens", "seed", "presencePenalty", "presence_penalty", "frequencyPenalty", "frequency_penalty", "responseLogprobs", "response_logprobs", "logprobs", "audioTimestamp", "audio_timestamp"} {
		s[key] = scalar(key)
	}
	for _, key := range []string{"responseMimeType", "response_mime_type"} {
		s[key] = mediaType(key)
	}
	for _, key := range []string{"responseModalities", "response_modalities", "thinkingConfig", "thinking_config", "mediaResolution", "media_resolution"} {
		s[key] = token(key)
	}
	for _, key := range []string{"speechConfig", "speech_config"} {
		s[key] = objectOf(key, speechConfigShape)
	}
	return s
}

// extended copies a shape once, while the registries are initialized.
func extended(base shape, extra shape) shape {
	s := shape{}
	for k, h := range base {
		s[k] = h
	}
	for k, h := range extra {
		s[k] = h
	}
	return s
}

var hostedCall = shape{
	"id": identifierOf("id"), "type": token("type"), "call_id": identifierOf("call_id"), "status": token("status"),
	"server_label": token("server_label"), "name": token("name"), "container_id": identifierOf("container_id"),
	"approval_request_id": identifierOf("approval_request_id"),
}

func (r *redaction) responsesItem(o *jsonObject, path string) bool {
	value := o.field("type")
	if _, null := value.(jsonNull); value != nil && !null {
		if _, ok := value.(*jsonString); !ok {
			if r.restore != nil {
				return r.readWholeValue(o, path, "")
			}
			r.invalid()
			return false
		}
	}
	typ := str(value)
	s, ok := responsesItems[typ]
	if !ok && strings.HasSuffix(typ, "_call") && object(o.field("action")) != nil {
		s, ok = hostedCall, true
	}
	if !ok {
		if r.restore != nil {
			return r.readWholeValue(o, path, "")
		}
		r.invalid()
		return false
	}
	return r.object(s, o, path)
}
func (r *redaction) chatToolCall(o *jsonObject, path string) bool {
	s, ok := chatToolCalls[str(o.field("type"))]
	if !ok {
		if r.restore != nil {
			return r.readWholeValue(o, path, "")
		}
		r.invalid()
		return false
	}
	return r.object(s, o, path)
}
