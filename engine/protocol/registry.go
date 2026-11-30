package protocol

import (
	"maps"
	"slices"
	"strings"

	"github.com/andreeyka/llm-guard/engine/domain"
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

// providerMembers is the registry of top-level request members a format
// sends to the provider but not to the model. The provider stores them and
// shows them to whoever reads its logs or dashboard, so their text is read
// like model text: a value the rules match is masked, and a member of an
// unexpected shape is refused.
var providerMembers = map[domain.WireFormat]map[string]partHandler{
	domain.WireFormatOpenAIResponses: {"metadata": stringMapOf("metadata")},
	domain.WireFormatOpenAIChat:      {"metadata": stringMapOf("metadata")},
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
