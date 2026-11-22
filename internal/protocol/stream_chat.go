package protocol

import (
	"context"
	"llm-guard/internal/domain"
	"llm-guard/internal/payload"

	"strings"
)

const (
	chatDeltaField   = "delta"
	chatContentField = "content"
)

// chatChoiceIndex retains an exact nonnegative integer lexeme, never a float or
// an array position. JSON validation already rules out noncanonical leading 0s.
// A string-backed identity also avoids imposing a machine-integer size limit.
type chatChoiceIndex string

type chatStreamChannel struct {
	tail     tail
	finished bool
}

// ChatStream transforms ordered, decoded UTF-8 OpenAI Chat JSON chunks before
// the host's downstream data: writer. It restores only choices[].delta.content
// strings, with an independent bounded tail per exact choice.index. Construct
// one instance per request/lease and call Feed sequentially, not concurrently.
// It owns neither the resolver nor lease lifecycle, and creates no storage.
//
// This is not an SSE reader, hook registration or complete Task 8 processor.
// In particular the host may generate [DONE] after the interception callback:
// Feed never relies on observing it. Explicit non-null finish_reason flushes
// only that choice's suffix, literally, inside its still-writable JSON chunk.
// If that terminal chunk has no content string, a field is added only when a
// suffix remains.
// NewChatStream leaves tools opaque, as before. NewChatStreamWithTools explicitly
// opts into the separately bounded function-argument path; runtime does not use
// that constructor. Metadata, reasoning and other opaque fields remain exact.
// Input is never mutated; errors publish no body and commit no channel state.
// A finished choice cannot resume in this instance. Discard the instance when
// its request ends, including on disconnect; no response history is retained.
type ChatStream struct {
	resolver payload.Resolver

	channels map[chatChoiceIndex]chatStreamChannel
	tools    *chatStreamTools
}

func NewChatStream(resolver payload.Resolver) *ChatStream {
	return &ChatStream{resolver: resolver, channels: make(map[chatChoiceIndex]chatStreamChannel)}
}

type chatStreamChoice struct {
	index    chatChoiceIndex
	object   *jsonObject
	delta    *jsonObject
	content  *jsonString
	terminal bool
	reason   chatFinishReason
}

func (s *ChatStream) Feed(ctx context.Context, body []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, ResponseFailure(err)
	}
	if s.tools != nil && len(body) > s.tools.policy.MaxBodyBytes {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	choices, err := parseChatStreamChoices(body)
	if err != nil {
		return nil, err
	}
	toolDraft := s.tools.draft()
	// tail contains a value-only pending array/length and an immutable lease;
	// copying it snapshots pending state while sharing only the same resolver.
	// Stage just this chunk's channels, never clone or buffer response history.
	draft := make(map[chatChoiceIndex]chatStreamChannel, len(choices))
	editor := responseRestorer{ctx: ctx, resolver: s.resolver}
	newChannels := 0
	for _, choice := range choices {
		channel, exists := s.channels[choice.index]
		if !exists {
			if toolDraft != nil {
				if len(s.channels)+newChannels >= toolDraft.policy.MaxCalls {
					return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
				}
				if err := toolDraft.reserve(len(choice.index)); err != nil {
					return nil, err
				}
			}
			newChannels++
			channel.tail = *newTail(s.resolver)
		}
		if channel.finished {
			return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
		var output string
		if choice.content != nil {
			output, err = channel.tail.Feed(ctx, choice.content.value)
			if err != nil {
				return nil, ResponseFailure(err)
			}
		}
		if choice.terminal {
			suffix, err := channel.tail.Finish(ctx)
			if err != nil {
				return nil, ResponseFailure(err)
			}
			output += suffix
			channel.finished = true
		}
		var fields []chatStreamField
		if choice.content != nil {
			if err := editor.replaceString(choice.content, output); err != nil {
				return nil, ResponseFailure(err)
			}
		} else if output != "" {
			literal, err := encodeJSONString(output)
			if err != nil {
				return nil, ResponseFailure(err)
			}
			fields = append(fields, chatStreamField{name: chatContentField, literal: literal})
		}
		if toolDraft != nil {
			literal, err := toolDraft.transform(choice, &editor)
			if err != nil {
				return nil, ResponseFailure(err)
			}
			if literal != "" {
				fields = append(fields, chatStreamField{name: chatToolCallsField, literal: literal})
			}
		}
		if len(fields) != 0 {
			choice.deltaFieldsEdit(fields, &editor)
		}
		draft[choice.index] = channel
	}
	out := body
	if len(editor.edits) != 0 {
		out, err = ApplyBodyEdits(body, editor.edits)
		if err != nil {
			return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
	}
	if toolDraft != nil && len(out) > toolDraft.policy.MaxBodyBytes {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	if err := ctx.Err(); err != nil {
		return nil, ResponseFailure(err)
	}
	for index, channel := range draft {
		s.channels[index] = channel
	}
	if toolDraft != nil {
		s.tools = toolDraft
	}
	return out, nil
}

type chatStreamField struct {
	name, literal string
}

// Aggregate additions to one object into a single zero-width edit. In
// particular, simultaneous text-tail and tool flushes must not compete at the
// same delta close or independently replace a null/missing delta.
func (c chatStreamChoice) deltaFieldsEdit(fields []chatStreamField, editor *responseRestorer) {
	if c.delta != nil {
		chatObjectFieldsEdit(c.delta, fields, editor)
		return
	}
	var object strings.Builder
	object.WriteByte('{')
	for i, field := range fields {
		if i != 0 {
			object.WriteByte(',')
		}
		object.WriteString(`"` + field.name + `":` + field.literal)
	}
	object.WriteByte('}')
	chatObjectFieldsEdit(c.object, []chatStreamField{{name: chatDeltaField, literal: object.String()}}, editor)
}

// Callers supply only missing/null fields, validated from the typed parse tree.
func chatObjectFieldsEdit(object *jsonObject, fields []chatStreamField, editor *responseRestorer) {
	var added strings.Builder
	count := len(object.fields)
	for _, field := range fields {
		if node, ok := object.field(field.name).(jsonNull); ok {
			editor.edits = append(editor.edits, domain.BodyEdit{Start: node.start, End: node.start + len("null"), Replacement: field.literal})
			continue
		}
		if count != 0 {
			added.WriteByte(',')
		}
		added.WriteString(`"` + field.name + `":` + field.literal)
		count++
	}
	if added.Len() != 0 {
		editor.edits = append(editor.edits, domain.BodyEdit{Start: object.close, End: object.close, Replacement: added.String()})
	}
}

// Validate the complete chunk, including unique channel identities, before
// restoring any values.
func parseChatStreamChoices(body []byte) ([]chatStreamChoice, error) {
	root, err := parseJSONSpans(body)
	if err != nil {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	object, ok := root.(*jsonObject)
	if !ok {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	if kind, ok := stringValue(object.field("object")); !ok || kind != "chat.completion.chunk" {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidWireFormat}
	}
	items, ok := jsonArrayItems(object.field("choices"))
	if !ok {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	choices := make([]chatStreamChoice, 0, len(items))
	seen := make(map[chatChoiceIndex]struct{}, len(items))
	for _, item := range items {
		object, ok := item.(*jsonObject)
		if !ok {
			return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
		number, ok := object.field("index").(*jsonNumber)
		if !ok || strings.ContainsAny(number.String(), "-.eE") {
			return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
		choice := chatStreamChoice{index: chatChoiceIndex(number.String()), object: object}
		if _, duplicate := seen[choice.index]; duplicate {
			return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
		seen[choice.index] = struct{}{}
		switch reason := object.field("finish_reason").(type) {
		case nil, jsonNull:
		case *jsonString:
			if reason.value == "" {
				return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
			}
			choice.terminal = true
			choice.reason = chatFinishReason(reason.value)
		default:
			return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
		switch delta := object.field(chatDeltaField).(type) {
		case *jsonObject:
			choice.delta = delta
			switch content := delta.field(chatContentField).(type) {
			case nil, jsonNull:
			case *jsonString:
				choice.content = content
			default:
				return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
			}
		case nil, jsonNull:
			if !choice.terminal {
				return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
			}
		default:
			return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
		choices = append(choices, choice)
	}
	return choices, nil
}

// ValidateChatStreamChunk also verifies that emitted deltas only carry fields
// with a restoration path for the request's admitted capabilities.
func ValidateChatStreamChunk(body []byte, allowTools bool) error {
	choices, err := parseChatStreamChoices(body)
	if err != nil {
		return err
	}
	for _, choice := range choices {
		if choice.delta != nil {
			for key := range choice.delta.fields {
				if key != "content" && key != "role" && !(key == chatToolCallsField && allowTools) {
					return &domain.Error{Code: domain.ErrorCodeInvalidInput}
				}
			}
		}
	}
	return nil
}
