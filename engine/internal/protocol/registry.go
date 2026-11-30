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
// none (images, audio, files, encrypted reasoning, references). Anything not
// registered is refused, so a payload never reaches the provider with text
// the rules did not read while Coverage claims Complete. Which text is
// sensitive is still decided by the YAML rules, not by these tables.

// partHandler walks one registered part or item and reports an edit.
type partHandler func(r *redaction, m map[string]any, path string) bool

// textOf walks the string members key of a part.
func textOf(keys ...string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		changed := false
		for _, key := range keys {
			changed = r.stringField(m, key, joinPath(path, key)) || changed
		}
		return changed
	}
}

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
		return r.toolArguments(m[key], joinPath(path, key))
	}
}

// media declares a type without model-readable text.
func media(*redaction, map[string]any, string) bool { return false }

// both walks two handlers over one value.
func both(a, b partHandler) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		x := a(r, m, path)
		return b(r, m, path) || x
	}
}

// technical members are identifiers and discriminators, never model text.
var technical = map[string]bool{
	"id": true, "type": true, "call_id": true, "status": true, "item_id": true, "tool_use_id": true,
	"container_id": true, "approval_request_id": true, "server_label": true, "name": true,
	"encrypted_content": true, "signature": true, "file_id": true,
}

// stringsOf walks every string leaf of an item except technical members.
func stringsOf(skip ...string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		changed := false
		for _, key := range slices.Sorted(maps.Keys(m)) {
			value := m[key]
			if technical[key] || slices.Contains(skip, key) {
				continue
			}
			err := visitStrings(value, func(n *jsonString) error {
				if technical[n.location.key] {
					return nil
				}
				changed = r.text(n, n.location.pointer()) || changed
				return r.err
			})
			if err != nil && r.err == nil {
				r.err = err
			}
		}
		return changed
	}
}

// partRegistry holds the content part types of each format, keyed by "type".
// Gemini parts are unions keyed by member name: see geminiPart. It is set in
// init because Claude parts nest parts (documents, tool results).
var partRegistry map[domain.WireFormat]map[string]partHandler

func init() { partRegistry = formatParts() }

func formatParts() map[domain.WireFormat]map[string]partHandler {
	return map[domain.WireFormat]map[string]partHandler{
		domain.WireFormatOpenAIChat: {
			"text":        textOf("text"),
			"refusal":     textOf("refusal"),
			"image_url":   media,
			"input_audio": media,
			"file":        media,
		},
		domain.WireFormatOpenAIResponses: {
			"input_text":     textOf("text"),
			"output_text":    textOf("text"),
			"summary_text":   textOf("text"),
			"reasoning_text": textOf("text"),
			"refusal":        textOf("refusal"),
			"input_image":    media,
			"input_file":     media,
			"input_audio":    media,
		},
		domain.WireFormatClaude: {
			"text":                   textOf("text"),
			"thinking":               textOf("thinking"),
			"redacted_thinking":      media,
			"image":                  media,
			"container_upload":       media,
			"tool_use":               requiredArguments("input"),
			"server_tool_use":        requiredArguments("input"),
			"mcp_tool_use":           requiredArguments("input"),
			"tool_result":            contentOf("content"),
			"mcp_tool_result":        contentOf("content"),
			"document":               claudeDocument,
			"search_result":          both(textOf("title", "source"), contentOf("content")),
			"web_search_tool_result": stringsOf("url"),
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

// claudeDocument walks a document's text sources, title and context. Binary
// sources (base64, URL, uploaded file) carry no text the walker can read.
func claudeDocument(r *redaction, m map[string]any, path string) bool {
	changed := textOf("title", "context")(r, m, path)
	source, ok := m["source"].(*jsonObject)
	if !ok {
		r.invalid()
		return false
	}
	sourcePath := joinPath(path, "source")
	typ, _ := stringValue(source.field("type"))
	switch typ {
	case "text":
		return r.stringField(source.fields, "data", joinPath(sourcePath, "data")) || changed
	case "content":
		return r.contentField(source.fields, "content", sourcePath) || changed
	case "base64", "url", "file":
		return changed
	}
	r.invalid()
	return false
}

// geminiMembers is the Gemini Part union. Each member is text-bearing or
// media; parts with any other member are refused.
var geminiMembers = map[string]partHandler{
	"text":                  textOf("text"),
	"functionCall":          geminiCall("functionCall", "args"),
	"function_call":         geminiCall("function_call", "args"),
	"functionResponse":      geminiCall("functionResponse", "response"),
	"function_response":     geminiCall("function_response", "response"),
	"executableCode":        geminiMember("executableCode", "code"),
	"executable_code":       geminiMember("executable_code", "code"),
	"codeExecutionResult":   geminiMember("codeExecutionResult", "output"),
	"code_execution_result": geminiMember("code_execution_result", "output"),
	"inlineData":            media,
	"inline_data":           media,
	"fileData":              media,
	"file_data":             media,
	"videoMetadata":         media,
	"video_metadata":        media,
	"thought":               media,
	"thoughtSignature":      media,
	"thought_signature":     media,
	"partMetadata":          media,
	"part_metadata":         media,
}

func (r *redaction) geminiPart(m map[string]any, path string) bool {
	changed := false
	for _, key := range slices.Sorted(maps.Keys(m)) {
		handler, ok := geminiMembers[key]
		if !ok {
			r.invalid()
			return false
		}
		changed = handler(r, m, path) || changed
	}
	return changed
}

// geminiCall walks the arguments or response object of a function member.
func geminiCall(member, field string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		obj, ok := m[member].(*jsonObject)
		if !ok {
			r.invalid()
			return false
		}
		value := obj.field(field)
		if value == nil {
			return false
		}
		if _, ok := value.(*jsonObject); !ok {
			r.invalid()
			return false
		}
		return r.argumentValues(value, joinPath(joinPath(path, member), field))
	}
}

// geminiMember walks one text member of an object member.
func geminiMember(member, field string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		obj, ok := m[member].(*jsonObject)
		if !ok {
			r.invalid()
			return false
		}
		return r.stringField(obj.fields, field, joinPath(joinPath(path, member), field))
	}
}

// requestMembers is the registry of top-level request members of a format,
// one entry per member the provider documents. Each member is one of:
//
//   - conversation (nil): the messages, instructions and tools that
//     modelPayload walks as model text;
//   - text: a value the provider keeps or acts on that a client may fill with
//     user data (metadata, user, safety_identifier, prompt_cache_key, stop
//     sequences, predicted output, prompt variables, search location, Gemini
//     labels, MCP server settings). The rules read it like model text, so a
//     match is masked with the same deterministic marker as anywhere else in
//     the scope;
//   - identifier: a reference the engine or the provider resolves
//     (previous_response_id, conversation, cachedContent, a Claude container
//     or thread). It must be a short token; text there is refused, never
//     read, since masking it would break the reference;
//   - option: a number, boolean, enumeration or model name that carries no
//     user data; it is not read;
//   - provider credential: a value addressed to the provider itself, such as
//     the token of an MCP server it calls (providerCredentials). It is sent as
//     is, never read, and never journaled.
//
// A member the registry does not list is read whole, keys and values, so a
// new or misspelled member never carries text past the rules.
//
// It is set in init because a member may hold a nested request of its format
// (Gemini countTokens, batchEmbedContents), walked by the same registry.
var requestMembers map[domain.WireFormat]map[string]partHandler

func init() { requestMembers = requestMemberRegistry() }

func requestMemberRegistry() map[domain.WireFormat]map[string]partHandler {
	return map[domain.WireFormat]map[string]partHandler{
		domain.WireFormatOpenAIResponses: {
			"input": nil, "instructions": nil, "tools": nil, "text": nil,
			// The items of a conversation (POST /v1/conversations and its
			// /items) are input items.
			"items": nil,

			"metadata":          stringMapOf("metadata"),
			"client_metadata":   everyString("client_metadata"),
			"user":              stringOf("user"),
			"safety_identifier": stringOf("safety_identifier"),
			"prompt_cache_key":  stringOf("prompt_cache_key"),
			"prompt":            promptOf("prompt"),

			"previous_response_id": identifierOf("previous_response_id"),
			"conversation":         conversationOf("conversation"),

			"model": option, "stream": option, "store": option, "background": option, "include": option,
			"max_output_tokens": option, "max_tool_calls": option, "parallel_tool_calls": option,
			"prompt_cache_retention": option, "reasoning": option, "service_tier": option, "stream_options": option,
			"temperature": option, "tool_choice": option, "top_logprobs": option, "top_p": option, "truncation": option,
		},
		domain.WireFormatOpenAIChat: {
			"messages": nil, "tools": nil,

			// Legacy completions (prompt, suffix) and embeddings (input) share
			// the members of this format.
			"prompt": promptTextOf("prompt"),
			"suffix": stringOf("suffix"),
			"input":  promptTextOf("input"),
			"echo":   option, "best_of": option, "dimensions": option, "encoding_format": option,

			"metadata":           stringMapOf("metadata"),
			"user":               stringOf("user"),
			"safety_identifier":  stringOf("safety_identifier"),
			"prompt_cache_key":   stringOf("prompt_cache_key"),
			"stop":               stopOf("stop"),
			"prediction":         predictionOf("prediction"),
			"web_search_options": everyString("web_search_options"),
			"response_format":    descriptionsOf("response_format"),
			"functions":          descriptionsOf("functions"),

			"model": option, "audio": option, "frequency_penalty": option, "function_call": option, "logit_bias": option,
			"logprobs": option, "max_completion_tokens": option, "max_tokens": option, "modalities": option, "n": option,
			"parallel_tool_calls": option, "presence_penalty": option, "prompt_cache_retention": option,
			"reasoning_effort": option, "seed": option, "service_tier": option, "store": option, "stream": option,
			"stream_options": option, "temperature": option, "tool_choice": option, "top_logprobs": option,
			"top_p": option, "verbosity": option,
		},
		domain.WireFormatClaude: {
			"messages": nil, "system": nil, "tools": nil,

			"metadata":       stringMapOf("metadata"),
			"stop_sequences": stopOf("stop_sequences"),
			"mcp_servers":    exceptCredentials(everyString("mcp_servers")),
			"output_format":  descriptionsOf("output_format"),
			"output_config":  descriptionsOf("output_config"),

			"container": identifiersOf("container"),
			"thread":    identifiersOf("thread"),

			"model": option, "max_tokens": option, "stream": option, "temperature": option, "top_k": option,
			"top_p": option, "tool_choice": option, "thinking": option, "service_tier": option,
			"context_management": option, "cache_control": option, "inference_geo": option, "anthropic_version": option,
		},
		domain.WireFormatGemini: geminiRequestMembers(),
	}
}

// geminiRequestMembers lists the top-level members of a Gemini or Vertex AI request in both
// spellings the JSON mapping of its protocol accepts.
func geminiRequestMembers() map[string]partHandler {
	m := map[string]partHandler{"contents": nil, "tools": nil, "model": option, "title": stringOf("title")}
	for _, names := range [][2]string{
		{"systemInstruction", "system_instruction"}, {"generationConfig", "generation_config"},
		{"cachedContent", "cached_content"}, {"labels", "labels"}, {"toolConfig", "tool_config"},
		{"safetySettings", "safety_settings"}, {"modelArmorConfig", "model_armor_config"},
		{"generateContentRequest", "generate_content_request"}, {"content", "content"}, {"requests", "requests"},
		{"taskType", "task_type"}, {"outputDimensionality", "output_dimensionality"},
	} {
		for _, name := range names {
			switch names[0] {
			case "systemInstruction":
				m[name] = nil
			case "generationConfig":
				m[name] = generationConfigOf(name)
			case "cachedContent":
				m[name] = identifierOf(name)
			case "labels":
				m[name] = stringMapOf(name)
			case "modelArmorConfig":
				m[name] = identifiersOf(name)
			case "generateContentRequest":
				// countTokens may wrap a whole generate request.
				m[name] = nestedRequest(name)
			case "content":
				// embedContent embeds one content.
				m[name] = contentItemOf(name)
			case "requests":
				// batchEmbedContents: a list of embedContent requests.
				m[name] = nestedRequests(name)
			default:
				m[name] = option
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

// nestedRequest walks a member holding a whole request of the format.
func nestedRequest(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		o, ok := m[key].(*jsonObject)
		if !ok {
			r.invalid()
			return false
		}
		return r.payload(o.fields, joinPath(path, key))
	}
}

// nestedRequests walks a member holding a list of requests of the format.
func nestedRequests(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		items, ok := jsonArrayItems(m[key])
		if !ok {
			r.invalid()
			return false
		}
		changed := false
		for i, item := range items {
			o, ok := item.(*jsonObject)
			if !ok {
				r.invalid()
				return false
			}
			changed = r.payload(o.fields, indexPath(joinPath(path, key), i)) || changed
		}
		return changed
	}
}

// contentItemOf walks a member holding one conversation entry of the
// format, such as the content of a Gemini embedContent request.
func contentItemOf(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		o, ok := m[key].(*jsonObject)
		if !ok {
			r.invalid()
			return false
		}
		return r.item(o.fields, joinPath(path, key))
	}
}

// generationConfigOf walks a Gemini generation config: stop sequences are
// text, the descriptions of a response schema are model text, every other
// member is an option.
func generationConfigOf(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		config, ok := m[key].(*jsonObject)
		if !ok {
			if _, null := m[key].(jsonNull); !null {
				r.invalid()
			}
			return false
		}
		path = joinPath(path, key)
		changed := false
		for _, name := range config.keys {
			switch name {
			case "stopSequences", "stop_sequences":
				changed = stopOf(name)(r, config.fields, path) || changed
			case "responseSchema", "response_schema", "responseJsonSchema", "response_json_schema", "_responseJsonSchema":
				changed = descriptionsOf(name)(r, config.fields, path) || changed
			}
		}
		return changed
	}
}

// identifiersOf checks a member made of references only: every string in it
// is an identifier, at any depth; numbers, booleans and keys are free.
func identifiersOf(key string) partHandler {
	return func(r *redaction, m map[string]any, _ string) bool {
		if err := visitStrings(m[key], func(n *jsonString) error {
			if !identifier(n) {
				r.invalid()
			}
			return nil
		}); err != nil {
			r.invalid()
		}
		return false
	}
}

// members walks the top-level members of a format with a registry, except
// the conversation, in key order.
func (r *redaction) members(m map[string]any, path string) bool {
	registry, ok := requestMembers[r.format]
	if !ok {
		return false
	}
	changed := false
	for _, key := range slices.Sorted(maps.Keys(m)) {
		handler, listed := registry[key]
		if !listed {
			handler = everyString(key)
		}
		if handler != nil {
			changed = handler(r, m, path) || changed
		}
	}
	return changed
}

// option declares a member without user data.
func option(*redaction, map[string]any, string) bool { return false }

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
		saved := r.skip
		for key := range m {
			for _, n := range credentialNodes(providerCredentials[r.format], key, m[key]) {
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

// everyString reads every string of a member, object keys included.
func everyString(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		before := len(r.edits)
		r.everyString(m[key], joinPath(path, key))
		return len(r.edits) > before
	}
}

func (r *redaction) everyString(v any, path string) {
	switch v := v.(type) {
	case *jsonString:
		r.text(v, path)
	case *jsonObject:
		for i, name := range v.keys {
			p := joinPath(path, name)
			r.text(v.names[i], p)
			r.everyString(v.fields[name], p)
		}
	case *jsonArray:
		for i, item := range v.items {
			r.everyString(item, indexPath(path, i))
		}
	}
}

// identifierOf checks a member holding a reference: a token of letters,
// digits and . _ : - / of at most 256 bytes. It is never rewritten.
func identifierOf(key string) partHandler {
	return func(r *redaction, m map[string]any, _ string) bool {
		if _, null := m[key].(jsonNull); !null && !identifier(m[key]) {
			r.invalid()
		}
		return false
	}
}

func identifier(v any) bool {
	s, ok := stringValue(v)
	return ok && s != "" && len(s) <= 256 && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-/") == ""
}

// conversationOf checks a Responses conversation: an identifier or an
// object whose only member is its id.
func conversationOf(key string) partHandler {
	return func(r *redaction, m map[string]any, _ string) bool {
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
			switch value := prompt.fields[name]; name {
			case "id":
				if !identifier(value) {
					r.invalid()
				}
			case "version":
				if _, null := value.(jsonNull); !null && !identifier(value) {
					r.invalid()
				}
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
		switch value := vars.fields[name].(type) {
		case *jsonString:
			changed = r.text(value, p) || changed
		case *jsonObject:
			changed = r.part(value.fields, p) || changed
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
			if typ, _ := stringValue(v.field("type")); typ != "content" || len(v.keys) != 2 {
				r.invalid()
				return false
			}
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
				changed = r.text(v.names[i], joinPath(path, name)) || changed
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
var responsesItems = map[string]partHandler{
	"":                        contentOf("content"),
	"message":                 contentOf("content"),
	"function_call":           encodedArgumentsOf("arguments"),
	"function_call_output":    contentOf("output"),
	"custom_tool_call":        textOf("input"),
	"custom_tool_call_output": contentOf("output"),
	"reasoning":               contentOf("summary", "content"),
	"web_search_call":         stringsOf(),
	"computer_call":           stringsOf(),
	"local_shell_call":        stringsOf(),
	"local_shell_call_output": stringsOf(),
	"shell_call":              stringsOf(),
	"shell_call_output":       stringsOf(),
	"apply_patch_call":        stringsOf(),
	"apply_patch_call_output": stringsOf(),
	"file_search_call":        stringsOf(),
	"code_interpreter_call":   stringsOf(),
	"mcp_call":                both(encodedArgumentsOf("arguments"), stringsOf("arguments")),
	"mcp_approval_request":    encodedArgumentsOf("arguments"),
	"mcp_approval_response":   textOf("reason"),
	"mcp_list_tools":          both(descriptionsOf("tools"), textOf("error")),
	"additional_tools":        descriptionsOf("tools"),
	"image_generation_call":   media,
	"computer_call_output":    media,
	"item_reference":          media,
	"compaction":              media,
	"configuration_update":    media,
}

func descriptionsOf(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		before := len(r.edits)
		r.descriptions(m[key], joinPath(path, key))
		return len(r.edits) > before
	}
}

func (r *redaction) responsesItem(m map[string]any, path string) bool {
	typ, _ := stringValue(m["type"])
	handler, ok := responsesItems[typ]
	if !ok && strings.HasSuffix(typ, "_call") && object(m["action"]) != nil {
		// A hosted tool call keeps its payload in strings beside an action
		// object; every string of the item is read, whatever the tool.
		handler, ok = stringsOf(), true
	}
	if !ok {
		r.invalid()
		return false
	}
	return handler(r, m, path)
}

// chatMessage walks the Chat message members besides content: tool calls,
// the deprecated function_call and an assistant refusal.
func (r *redaction) chatMessage(m map[string]any, path string) bool {
	changed := r.stringField(m, "refusal", joinPath(path, "refusal"))
	if call, ok := m["function_call"].(*jsonObject); ok {
		changed = r.toolArguments(call.field("arguments"), joinPath(path, "function_call/arguments")) || changed
	} else if _, null := m["function_call"].(jsonNull); m["function_call"] != nil && !null {
		r.invalid()
	}
	calls, ok := jsonArrayItems(m["tool_calls"])
	if _, null := m["tool_calls"].(jsonNull); m["tool_calls"] != nil && !null && !ok {
		r.invalid()
	}
	for i, v := range calls {
		call := object(v)
		p := indexPath(joinPath(path, "tool_calls"), i)
		if str(call.field("type")) == "custom" {
			custom := object(call.field("custom"))
			if text, ok := custom.field("input").(*jsonString); ok {
				changed = r.text(text, p+"/custom/input") || changed
			} else {
				r.invalid()
			}
			continue
		}
		fn := object(call.field("function"))
		changed = r.toolArguments(fn.field("arguments"), p+"/function/arguments") || changed
	}
	return changed
}
