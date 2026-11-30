package protocol

import (
	"bytes"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"strings"
)

// SSE data lines join with LF. Each segment maps a JSON payload span to its
// original wire offsets, so even pretty/multiline JSON keeps all SSE metadata.
// A valid JSON string literal cannot cross the inserted, unescaped LF boundary.
// This parser is shared by the named-event Claude and Responses transforms;
// provider event policy and channel identity belong to their respective callers.
type sseDataSpan struct {
	payloadStart, payloadEnd int
	wireStart                int
}

type sseJSONEvent struct {
	kind   string
	object *jsonObject
	spans  []sseDataSpan
	named  bool
}

func parseWireEvent(wire []byte, first, allowUnnamed, untyped bool) (*sseJSONEvent, error) {
	var payload []byte
	var spans []sseDataSpan
	var name string
	var named bool
	position := 0
	if first && bytes.HasPrefix(wire, []byte("\xef\xbb\xbf")) {
		position = 3
	}
	for position < len(wire) {
		end := bytes.IndexAny(wire[position:], "\r\n")
		if end < 0 {
			return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
		end += position
		start := position
		position = end + 1
		if wire[end] == '\r' && position < len(wire) && wire[position] == '\n' {
			position++
		}
		line := wire[start:end]
		// Bare JSON is a different host block protocol, not an opaque SSE field.
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) != 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
			return nil, &domain.Error{Code: domain.ErrorCodeInvalidWireFormat}
		}
		colon := bytes.IndexByte(line, ':')
		field, valueStart := line, end
		if colon >= 0 {
			field, valueStart = line[:colon], start+colon+1
			if valueStart < end && wire[valueStart] == ' ' {
				valueStart++
			}
		}
		switch string(field) {
		case "event":
			name = string(wire[valueStart:end])
			named = true
		case "data":
			if len(spans) != 0 {
				payload = append(payload, '\n')
			}
			span := sseDataSpan{payloadStart: len(payload), wireStart: valueStart}
			payload = append(payload, wire[valueStart:end]...)
			span.payloadEnd = len(payload)
			spans = append(spans, span)
		}
	}
	if len(spans) == 0 {
		return nil, nil
	}
	if untyped && bytes.Equal(bytes.TrimSpace(payload), []byte("[DONE]")) {
		return &sseJSONEvent{kind: "[DONE]"}, nil
	}
	root, err := parseJSONSpans(payload)
	if err != nil {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	object, ok := root.(*jsonObject)
	if !ok {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	kind, ok := stringValue(object.field("type"))
	if !untyped && (!ok || kind == "" || name != kind && (named || !allowUnnamed)) {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidWireFormat}
	}
	return &sseJSONEvent{kind: kind, object: object, spans: spans, named: named}, nil
}

func nonnegativeJSONIndex(value any) (string, bool) {
	number, ok := value.(*jsonNumber)
	if !ok || strings.ContainsAny(number.String(), "-.eE") {
		return "", false
	}
	return number.String(), true
}

func (e *sseJSONEvent) wireEdit(edit domain.BodyEdit) (domain.BodyEdit, error) {
	for _, s := range e.spans {
		if edit.Start >= s.payloadStart && edit.End <= s.payloadEnd {
			edit.Start += s.wireStart - s.payloadStart
			edit.End += s.wireStart - s.payloadStart
			return edit, nil
		}
	}
	return domain.BodyEdit{}, &domain.Error{Code: domain.ErrorCodeInvalidInput}
}

// parseBareEvent reads one complete JSON event pushed without SSE framing.
// The whole chunk is the payload, so edits map to the chunk unchanged. An
// untyped format also accepts the [DONE] sentinel; a typed one names the
// event by its "type" member.
func parseBareEvent(wire []byte, untyped bool) (*sseJSONEvent, error) {
	trimmed := bytes.TrimSpace(wire)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if untyped && bytes.Equal(trimmed, []byte("[DONE]")) {
		return &sseJSONEvent{kind: "[DONE]"}, nil
	}
	root, err := parseJSONSpans(wire)
	if err != nil {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	object, ok := root.(*jsonObject)
	if !ok {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	kind, ok := stringValue(object.field("type"))
	if !untyped && (!ok || kind == "") {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidWireFormat}
	}
	return &sseJSONEvent{kind: kind, object: object, spans: []sseDataSpan{{payloadEnd: len(wire)}}}, nil
}
