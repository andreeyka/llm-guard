package protocol

import (
	"context"
	"llm-guard/internal/domain"
	"llm-guard/internal/payload"

	"errors"
)

// Demask restores owned placeholders in ordinary JSON responses using the
// caller's existing resolver and lease. It neither detects new PII nor changes
// session lifecycle. No interceptor or plugin routing is registered here.
//
// Supported fields are Chat choices[].message.content (string or text parts)
// and tool_calls[].function.arguments; Responses output[].message content
// output_text and function_call.arguments; Claude content[] text and tool_use
// input objects; and Gemini candidates[].content.parts[] containing only text.
// Only string value literals inside a selected tool argument object recurse.
// IDs, names, keys, schemas and opaque/thinking/media channels are not walked.
//
// Gemini CLI has no independently verified ordinary-response envelope/host
// translation stage yet, so it is explicitly unsupported, as are image/video
// responses. SSE and request-mask-after-tool require separate integration.
//
// The resolver must satisfy payload.Resolver's ownership and safe error
// contract (normally *state.Store). Input is never mutated; on any failure no
// output is published. Successful no-op responses retain every original byte.
func Demask(ctx context.Context, body []byte, format domain.WireFormat, resolver payload.Resolver) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, ResponseFailure(err)
	}
	switch format {
	case domain.WireFormatOpenAIChat, domain.WireFormatOpenAIResponses, domain.WireFormatClaude, domain.WireFormatGemini:
	default:
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidWireFormat}
	}
	if len(body) == 0 {
		return body, nil
	}
	root, err := parseJSONSpans(body)
	if err != nil {
		// Never normalize duplicate keys, or expose parser input/diagnostics.
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	object, ok := root.(*jsonObject)
	if !ok {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	r := responseRestorer{ctx: ctx, resolver: resolver}
	switch format {
	case domain.WireFormatOpenAIChat:
		err = r.chat(object)
	case domain.WireFormatOpenAIResponses:
		err = r.responses(object)
	case domain.WireFormatClaude:
		err = r.claude(object)
	case domain.WireFormatGemini:
		err = r.gemini(object)
	}
	if err != nil {
		return nil, ResponseFailure(err)
	}
	if err := ctx.Err(); err != nil {
		return nil, ResponseFailure(err)
	}
	if len(r.edits) == 0 {
		return body, nil
	}
	out, err := ApplyBodyEdits(body, r.edits)
	if err != nil {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	if err := ctx.Err(); err != nil {
		return nil, ResponseFailure(err)
	}
	return out, nil
}

// All edits stay private until every selected field and lookup has succeeded.
type responseRestorer struct {
	ctx      context.Context
	resolver payload.Resolver

	edits []domain.BodyEdit
}

func (r *responseRestorer) chat(root *jsonObject) error {
	choices, _ := jsonArrayItems(root.field("choices"))
	for _, item := range choices {
		choice, _ := item.(*jsonObject)
		message, _ := choice.field("message").(*jsonObject)
		content := message.field("content")
		if err := r.text(content); err != nil {
			return err
		}
		parts, _ := jsonArrayItems(content)
		for _, item := range parts {
			part, _ := item.(*jsonObject)
			if typ, _ := stringValue(part.field("type")); typ == "text" {
				if err := r.text(part.field("text")); err != nil {
					return err
				}
			}
		}
		calls, _ := jsonArrayItems(message.field("tool_calls"))
		for _, item := range calls {
			call, _ := item.(*jsonObject)
			if typ, _ := stringValue(call.field("type")); typ != "function" {
				continue
			}
			function, _ := call.field("function").(*jsonObject)
			if err := r.arguments(function.field("arguments")); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *responseRestorer) responses(root *jsonObject) error {
	output, _ := jsonArrayItems(root.field("output"))
	for _, item := range output {
		item, _ := item.(*jsonObject)
		typ, _ := stringValue(item.field("type"))
		switch responsesItemKind(typ) {
		case responsesMessageItem:
			content, _ := jsonArrayItems(item.field("content"))
			for _, item := range content {
				part, _ := item.(*jsonObject)
				if typ, _ := stringValue(part.field("type")); typ == "output_text" {
					if err := r.text(part.field("text")); err != nil {
						return err
					}
				}
			}
		case responsesFunctionItem:
			if err := r.arguments(item.field("arguments")); err != nil {
				return err
			}
		case responsesCustomItem:
			if err := r.text(item.field("input")); err != nil {
				return err
			}
		case responsesReasoningItem:
			if err := restoreResponsesReasoning(r, item); err != nil {
				return err
			}
		}
	}
	return nil
}

func restoreResponsesReasoning(r *responseRestorer, item *jsonObject) error {
	summary, _ := jsonArrayItems(item.field("summary"))
	if err := restoreResponsesParts(r, summary, responsesSummaryText); err != nil {
		return err
	}
	content, _ := jsonArrayItems(item.field("content"))
	return restoreResponsesParts(r, content, responsesReasoningText)
}

func (r *responseRestorer) claude(root *jsonObject) error {
	content, _ := jsonArrayItems(root.field("content"))
	for _, item := range content {
		part, _ := item.(*jsonObject)
		switch typ, _ := stringValue(part.field("type")); typ {
		case "text":
			if err := r.text(part.field("text")); err != nil {
				return err
			}
		case "tool_use":
			input, ok := part.field("input").(*jsonObject)
			if !ok {
				return &domain.Error{Code: domain.ErrorCodeInvalidInput}
			}
			if err := r.argumentValues(input); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *responseRestorer) gemini(root *jsonObject) error {
	candidates, _ := jsonArrayItems(root.field("candidates"))
	for _, item := range candidates {
		candidate, _ := item.(*jsonObject)
		content, _ := candidate.field("content").(*jsonObject)
		parts, _ := jsonArrayItems(content.field("parts"))
		for _, item := range parts {
			part, _ := item.(*jsonObject)
			// Only the confirmed plain-text Part shape is supported. Presence
			// of any thought/signature or other union member is opaque, even
			// with an empty signature or a false/null thought flag.
			if part != nil && len(part.fields) == 1 {
				if err := r.text(part.field("text")); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (r *responseRestorer) text(value any) error {
	node, ok := value.(*jsonString)
	if !ok {
		return nil
	}
	edits, err := payload.RestoreEdits(r.ctx, r.resolver, node.value)
	if err != nil {
		return err
	}
	local, err := node.project(edits)
	r.edits = append(r.edits, local...)
	return err
}

func (r *responseRestorer) replaceString(node *jsonString, value string) error {
	if value == node.value {
		return nil
	}
	literal, err := encodeJSONString(value)
	if err != nil {
		return &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	r.edits = append(r.edits, domain.BodyEdit{Start: node.start, End: node.end, Replacement: literal})
	return nil
}

// arguments decodes only the selected JSON string, splices its string leaves,
// then escapes the resulting text once for its outer JSON string literal.
func (r *responseRestorer) arguments(value any) error {
	node, ok := value.(*jsonString)
	if !ok {
		return &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	object, err := parseToolArguments(node.value)
	if err != nil {
		return err
	}
	inner := responseRestorer{ctx: r.ctx, resolver: r.resolver}
	if err := inner.argumentValues(object); err != nil {
		return err
	}
	local, err := node.project(inner.edits)
	r.edits = append(r.edits, local...)
	return err
}

// Ordinary responses and explicitly enabled Chat tool streams share the same
// strict object parser and nested string-leaf restore, never raw replacement.
func (r *responseRestorer) restoreArgumentObject(text string) (string, error) {
	object, err := parseToolArguments(text)
	if err != nil {
		return "", err
	}
	inner := responseRestorer{ctx: r.ctx, resolver: r.resolver}
	if err := inner.argumentValues(object); err != nil {
		return "", err
	}
	if len(inner.edits) == 0 {
		return text, nil
	}
	restored, err := ApplyBodyEdits([]byte(text), inner.edits)
	if err != nil {
		return "", &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	return string(restored), nil
}

func parseToolArguments(text string) (*jsonObject, error) {
	value, err := parseJSONSpans([]byte(text))
	object, ok := value.(*jsonObject)
	if err != nil || !ok {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	return object, nil
}

// Recursion is confined to a selected tool's argument object. Keys are never
// values, and JSON-looking string leaves are restored as text, not reparsed.
func (r *responseRestorer) argumentValues(value any) error {
	if err := r.ctx.Err(); err != nil {
		return err
	}
	return visitArgumentStrings(value, func(node *jsonString) error { return r.text(node) })
}

func visitArgumentStrings(value any, visit func(*jsonString) error) error {
	switch value := value.(type) {
	case *jsonObject:
		for _, child := range value.fields {
			if err := visitArgumentStrings(child, visit); err != nil {
				return err
			}
		}
	case *jsonArray:
		for _, child := range value.items {
			if err := visitArgumentStrings(child, visit); err != nil {
				return err
			}
		}
	case *jsonString:
		return visit(value)
	}
	return nil
}

// Resolver/parse errors must never carry arbitrary diagnostics to the caller.
// Preserve the existing typed vocabulary and standard cancellation identity.
func ResponseFailure(err error) error {
	safe := &domain.Error{Code: domain.ErrorCodeSessionUnavailable}
	var typed *domain.Error
	if errors.As(err, &typed) && typed.Code.Validate() == nil {
		safe = typed
	}
	if errors.Is(err, context.Canceled) {
		return errors.Join(safe, context.Canceled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.Join(safe, context.DeadlineExceeded)
	}
	return safe
}
