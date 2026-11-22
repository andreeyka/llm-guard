package protocol

import (
	"slices"
	"strings"
)

type responsesItemKind string

const (
	responsesMessageItem   responsesItemKind = "message"
	responsesFunctionItem  responsesItemKind = "function_call"
	responsesActionItem    responsesItemKind = "web_search_call"
	responsesCustomItem    responsesItemKind = "custom_tool_call"
	responsesReasoningItem responsesItemKind = "reasoning"
)

// Hosted tools use an action object independent of their tool name.
func itemKind(typ string, action any) responsesItemKind {
	kind := responsesItemKind(typ)
	if kind != responsesFunctionItem && kind != responsesCustomItem && action != nil && strings.HasSuffix(typ, "_call") {
		return responsesActionItem
	}
	return kind
}

type responsesTextKind string

const (
	responsesInputText     responsesTextKind = "input_text"
	responsesOutputText    responsesTextKind = "output_text"
	responsesSummaryText   responsesTextKind = "summary_text"
	responsesReasoningText responsesTextKind = "reasoning_text"
)

const (
	responsesFunctionOutput responsesItemKind = "function_call_output"
	responsesCustomOutput   responsesItemKind = "custom_tool_call_output"
	responsesAdditionalTool responsesItemKind = "additional_tools"
)

func responsesStreamSupport(root *jsonObject) (supported, extended bool) {
	if v := root.field("previous_response_id"); v != nil {
		if _, ok := nonemptyString(v); !ok {
			return false, false
		}
	}
	for _, key := range []string{"messages", "background", "conversation", "modalities", "functions", "function_call"} {
		if root.field(key) != nil {
			return false, false
		}
	}
	if !validToolChoice(root.field("tool_choice")) {
		return false, false
	}
	if value := root.field("text"); value != nil && !validResponsesOptions(value, "verbosity", "format") {
		return false, false
	}
	if value := root.field("reasoning"); value != nil {
		if !validResponsesOptions(value, "effort", "summary", "context") {
			return false, false
		}
		extended = true
	}
	if tools := root.field("tools"); tools != nil {
		if !validResponsesTools(tools, true) {
			return false, false
		}
		extended = true
	}
	input := root.field("input")
	if _, ok := stringValue(input); ok {
		return true, extended
	}
	items, ok := jsonArrayItems(input)
	if !ok || len(items) == 0 {
		return false, false
	}
	for _, value := range items {
		item, ok := value.(*jsonObject)
		if !ok {
			return false, false
		}
		kind, _ := stringValue(item.field("type"))
		switch itemKind(kind, item.field("action")) {
		case "", responsesMessageItem:
			role, _ := stringValue(item.field("role"))
			switch role {
			case "user", "assistant", "developer", "system":
			default:
				return false, false
			}
			if !validResponsesText(item.field("content"), responsesInputText, responsesOutputText) {
				return false, false
			}
		case responsesActionItem:
			// The request walker checks the action's text values.
			extended = true
		case responsesAdditionalTool:
			role, _ := stringValue(item.field("role"))
			if role != "developer" || !validResponsesTools(item.field("tools"), true) {
				return false, false
			}
			extended = true
		case responsesReasoningItem:
			if _, ok := nonemptyString(item.field("id")); !ok || !validResponsesReasoning(item) {
				return false, false
			}
			extended = true
		case responsesFunctionItem:
			_, call := nonemptyString(item.field("call_id"))
			_, tool := streamToolName(item.field("name"))
			args, ok := stringValue(item.field("arguments"))
			if !call || !tool || !ok {
				return false, false
			}
			if _, err := parseToolArguments(args); err != nil {
				return false, false
			}
			extended = true
		case responsesCustomItem:
			_, call := nonemptyString(item.field("call_id"))
			_, tool := streamToolName(item.field("name"))
			if _, input := stringValue(item.field("input")); !call || !tool || !input {
				return false, false
			}
			extended = true
		case responsesFunctionOutput, responsesCustomOutput:
			if _, ok := nonemptyString(item.field("call_id")); !ok || !validResponsesText(item.field("output"), responsesInputText) {
				return false, false
			}
			extended = true
		default:
			return false, false
		}
	}
	return true, extended
}

func (r *redaction) toolArguments(value any, path string) bool {
	node, ok := value.(*jsonString)
	if !ok {
		r.invalid()
		return false
	}
	if r.err != nil {
		return false
	}
	object, err := parseToolArguments(node.value)
	if err != nil {
		r.err = err
		return false
	}
	inner := redaction{transform: r.transform}
	r.err = walkStrings(object, path, func(leaf *jsonString, p string) error {
		inner.text(leaf, p)
		return inner.err
	})
	if r.err != nil || len(inner.edits) == 0 {
		return false
	}
	return r.record(node, path, inner.edits)
}

func validResponsesOptions(value any, keys ...string) bool {
	object, ok := value.(*jsonObject)
	if !ok {
		return false
	}
	for _, key := range keys {
		field := object.field(key)
		if field == nil {
			continue
		}
		if key == "format" {
			format, ok := field.(*jsonObject)
			if !ok || len(format.fields) != 1 {
				return false
			}
			kind, _ := stringValue(format.field("type"))
			if kind != "text" {
				return false
			}
		} else if _, ok := nonemptyString(field); !ok {
			return false
		}
	}
	for key := range object.fields {
		if !slices.Contains(keys, key) {
			return false
		}
	}
	return true
}

func validResponsesTools(value any, allowNamespaces bool) bool {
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
		kind, _ := stringValue(tool.field("type"))
		if kind != "" && kind != "function" && kind != "custom" && kind != "namespace" {
			continue
		}
		name, ok := streamToolName(tool.field("name"))
		if _, duplicate := names[name]; !ok || duplicate {
			return false
		}
		names[name] = struct{}{}
		switch kind {
		case "function":
			params, ok := tool.field("parameters").(*jsonObject)
			if !ok {
				return false
			}
			if typ, _ := stringValue(params.field("type")); typ != "object" {
				return false
			}
		case "custom":
			if value := tool.field("format"); value != nil {
				format, ok := value.(*jsonObject)
				if !ok {
					return false
				}
				if typ, _ := stringValue(format.field("type")); typ != "text" && typ != "grammar" {
					return false
				}
			}
		case "namespace":
			if !allowNamespaces || !validResponsesTools(tool.field("tools"), false) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func nonemptyString(value any) (string, bool) {
	text, ok := stringValue(value)
	return text, ok && text != ""
}

func validResponsesText(value any, kinds ...responsesTextKind) bool {
	if _, ok := stringValue(value); ok {
		return true
	}
	return validResponsesTextParts(value, kinds...)
}

func validResponsesTextParts(value any, kinds ...responsesTextKind) bool {
	parts, ok := jsonArrayItems(value)
	if !ok {
		return false
	}
	for _, value := range parts {
		part, ok := value.(*jsonObject)
		if !ok {
			return false
		}
		kind, _ := stringValue(part.field("type"))
		if _, ok := stringValue(part.field("text")); !ok || !slices.Contains(kinds, responsesTextKind(kind)) {
			return false
		}
	}
	return true
}

func validResponsesReasoning(item *jsonObject) bool {
	switch item.field("encrypted_content").(type) {
	case nil, jsonNull, *jsonString:
	default:
		return false
	}
	if !validResponsesTextParts(item.field("summary"), responsesSummaryText) {
		return false
	}
	return item.field("content") == nil || validResponsesTextParts(item.field("content"), responsesReasoningText)
}
