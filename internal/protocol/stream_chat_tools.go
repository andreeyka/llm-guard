package protocol

import (
	"llm-guard/internal/domain"
	"llm-guard/internal/payload"

	"maps"
	"sort"
	"strings"
)

const chatToolCallsField = "tool_calls"

type chatFinishReason string

const (
	chatFinishTools          chatFinishReason = "tool_calls"
	chatFinishLegacyFunction chatFinishReason = "function_call"
)

type chatToolType string

const chatToolFunction chatToolType = "function"

type chatToolIndex string
type chatToolID string

type chatToolKey struct {
	choice chatChoiceIndex
	call   chatToolIndex
}

type chatStreamTool struct {
	id        chatToolID
	arguments string
	ordinal   int
}

// ChatStreamToolPolicy explicitly opts a pure processor into function argument
// buffering. It does not enable declared tools in runtime routing.
// MaxBodyBytes bounds each input/output chunk and shared retained argument/identity
// bytes. MaxCalls bounds request-wide call identities and choice identities,
// including finished tombstones. Neither limit is a per-call allowance.
type ChatStreamToolPolicy struct {
	MaxBodyBytes int
	MaxCalls     int
}

// NewChatStreamWithTools supports only indexed function tool_calls. Each new
// call must declare a nonempty id, type:function and nonempty function.name in
// its first delta. Later deltas may omit function/arguments, but must not repeat
// id/type/name. Legacy function_call, unknown tool types and alternate terminal
// reasons while tools are open fail explicitly. Call indexes may be sparse and
// arbitrarily large exact nonnegative integer lexemes, never array positions.
//
// Argument fragments are emptied until finish_reason:tool_calls for that exact
// choice, when all its buffers must be complete, unambiguous JSON objects. Only
// their string value leaves are restored. Existing terminal tool entries receive
// the complete arguments; missing entries are appended as index/function deltas
// inside the SAME JSON chunk. No IDs, success reasons or SSE frames are invented.
//
// This sequential API has no event sequence number: the owner must supply each
// transport chunk once, in order. Repeated declarations, indexes within a chunk,
// reused IDs and resumed finished choices are rejected; identical anonymous
// argument fragments cannot be distinguished from intentional repeated text.
// No hook/runtime integration or non-Chat tool protocol is enabled here.
func NewChatStreamWithTools(resolver payload.Resolver, policy ChatStreamToolPolicy) (*ChatStream, error) {
	if policy.MaxBodyBytes <= 0 || policy.MaxCalls <= 0 {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	processor := NewChatStream(resolver)
	processor.tools = &chatStreamTools{policy: policy, calls: make(map[chatToolKey]chatStreamTool)}
	return processor, nil
}

type chatStreamTools struct {
	policy        ChatStreamToolPolicy
	calls         map[chatToolKey]chatStreamTool
	bufferedBytes int
}

func (s *chatStreamTools) draft() *chatStreamTools {
	if s == nil {
		return nil
	}
	// Strings are immutable: extending/clearing an argument in this bounded
	// registry cannot mutate a published buffer. No response snapshots are kept.
	return &chatStreamTools{policy: s.policy, calls: maps.Clone(s.calls), bufferedBytes: s.bufferedBytes}
}

func (s *chatStreamTools) reserve(size int) error {
	// Subtraction avoids overflow, including when limits approach MaxInt.
	if size > s.policy.MaxBodyBytes-s.bufferedBytes {
		return &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	s.bufferedBytes += size
	return nil
}

type chatToolDelta struct {
	key       chatToolKey
	object    *jsonObject
	function  *jsonObject
	arguments *jsonString
}

func parseChatToolDelta(choice chatChoiceIndex, value any) (chatToolDelta, error) {
	invalid := &domain.Error{Code: domain.ErrorCodeInvalidInput}
	object, ok := value.(*jsonObject)
	if !ok {
		return chatToolDelta{}, invalid
	}
	index, ok := nonnegativeJSONIndex(object.field("index"))
	if !ok {
		return chatToolDelta{}, invalid
	}
	delta := chatToolDelta{key: chatToolKey{choice: choice, call: chatToolIndex(index)}, object: object}
	if value := object.field("function"); value != nil {
		function, ok := value.(*jsonObject)
		if !ok {
			return chatToolDelta{}, invalid
		}
		delta.function = function
		if value := function.field("arguments"); value != nil {
			arguments, ok := value.(*jsonString)
			if !ok {
				return chatToolDelta{}, invalid
			}
			delta.arguments = arguments
		}
	}
	return delta, nil
}

func (s *chatStreamTools) accept(delta chatToolDelta) error {
	invalid := &domain.Error{Code: domain.ErrorCodeInvalidInput}
	call, exists := s.calls[delta.key]
	if exists {
		// Only the initial declaration establishes identity/type/name. Reject
		// repeated metadata rather than guessing whether this is a replay.
		if delta.object.field("id") != nil || delta.object.field("type") != nil || delta.function.field("name") != nil {
			return invalid
		}
	} else {
		id, ok := stringValue(delta.object.field("id"))
		if !ok || id == "" {
			return invalid
		}
		kind, ok := stringValue(delta.object.field("type"))
		if !ok || chatToolType(kind) != chatToolFunction {
			return invalid
		}
		name, ok := stringValue(delta.function.field("name"))
		if !ok || name == "" {
			return invalid
		}
		if len(s.calls) >= s.policy.MaxCalls {
			return invalid
		}
		for _, previous := range s.calls {
			if previous.id == chatToolID(id) {
				return invalid
			}
		}
		// Each composite map key retains its own choice lexeme, in addition
		// to the separately retained text-channel identity.
		if err := s.reserve(len(delta.key.choice)); err != nil {
			return err
		}
		if err := s.reserve(len(delta.key.call)); err != nil {
			return err
		}
		if err := s.reserve(len(id)); err != nil {
			return err
		}
		call = chatStreamTool{id: chatToolID(id), ordinal: len(s.calls)}
	}
	if delta.arguments != nil {
		if err := s.reserve(len(delta.arguments.value)); err != nil {
			return err
		}
		call.arguments += delta.arguments.value
	}
	s.calls[delta.key] = call
	return nil
}

// transform edits existing tool entries and returns a missing tool_calls field
// literal for the caller to combine with any pending text-tail delta insertion.
func (s *chatStreamTools) transform(choice chatStreamChoice, editor *responseRestorer) (string, error) {
	invalid := &domain.Error{Code: domain.ErrorCodeInvalidInput}
	if choice.delta.field("function_call") != nil || choice.reason == chatFinishLegacyFunction {
		return "", invalid
	}
	var array *jsonArray
	if value := choice.delta.field(chatToolCallsField); value != nil {
		var ok bool
		array, ok = value.(*jsonArray)
		if !ok {
			return "", invalid
		}
	}
	deltas := make(map[chatToolKey]chatToolDelta)
	if array != nil {
		for _, item := range array.items {
			delta, err := parseChatToolDelta(choice.index, item)
			if err != nil {
				return "", err
			}
			if _, duplicate := deltas[delta.key]; duplicate {
				return "", invalid
			}
			if err := s.accept(delta); err != nil {
				return "", err
			}
			deltas[delta.key] = delta
			if !choice.terminal && delta.arguments != nil {
				if err := editor.replaceString(delta.arguments, ""); err != nil {
					return "", err
				}
			}
		}
	}
	if !choice.terminal {
		return "", nil
	}
	var keys []chatToolKey
	for key := range s.calls {
		if key.choice == choice.index {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		if choice.reason == chatFinishTools {
			return "", invalid
		}
		return "", nil
	}
	if choice.reason != chatFinishTools {
		return "", invalid
	}
	// Stable first-declaration order, not randomized map order or float sorting.
	sort.Slice(keys, func(i, j int) bool { return s.calls[keys[i]].ordinal < s.calls[keys[j]].ordinal })
	var added []string
	for _, key := range keys {
		call := s.calls[key]
		restored, err := editor.restoreArgumentObject(call.arguments)
		if err != nil {
			return "", err
		}
		literal, err := encodeJSONString(restored)
		if err != nil {
			return "", err
		}
		if delta, present := deltas[key]; present {
			switch {
			case delta.arguments != nil:
				if err := editor.replaceString(delta.arguments, restored); err != nil {
					return "", err
				}
			case delta.function != nil:
				chatObjectFieldsEdit(delta.function, []chatStreamField{{name: "arguments", literal: literal}}, editor)
			default:
				chatObjectFieldsEdit(delta.object, []chatStreamField{{name: "function", literal: `{"arguments":` + literal + `}`}}, editor)
			}
		} else {
			added = append(added, `{"index":`+string(key.call)+`,"function":{"arguments":`+literal+`}}`)
		}
		s.bufferedBytes -= len(call.arguments)
		call.arguments = ""
		s.calls[key] = call
	}
	if len(added) == 0 {
		return "", nil
	}
	literal := strings.Join(added, ",")
	if array == nil {
		return "[" + literal + "]", nil
	}
	if len(array.items) != 0 {
		literal = "," + literal
	}
	editor.edits = append(editor.edits, domain.BodyEdit{Start: array.close, End: array.close, Replacement: literal})
	return "", nil
}
