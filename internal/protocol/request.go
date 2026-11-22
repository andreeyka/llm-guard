package protocol

import (
	"llm-guard/internal/domain"

	"fmt"
	"sort"
)

type RedactResult struct {
	Edits []domain.BodyEdit
	Hits  []string
}
type RequestDocument struct {
	Body   []byte
	object *jsonObject
}

func PrepareRequestDocument(body []byte) (RequestDocument, error) {
	root, err := parseJSONSpans(body)
	if err != nil {
		return RequestDocument{}, err
	}
	object, ok := root.(*jsonObject)
	if !ok {
		return RequestDocument{}, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	return RequestDocument{Body: body, object: object}, nil
}

// Redact applies transform to each selected text value in the document.
func (d RequestDocument) Redact(format domain.WireFormat, transform func(string) ([]domain.BodyEdit, error)) (RedactResult, error) {
	r := &redaction{transform: transform, format: format}
	r.payload(d.object.fields, "")
	if r.err != nil {
		return RedactResult{}, r.err
	}
	return RedactResult{Edits: r.edits, Hits: r.hits}, nil
}

// ApplyBodyEdits splices edits that are sorted and non-overlapping, as the
// walker produces them.
func ApplyBodyEdits(body []byte, edits []domain.BodyEdit) ([]byte, error) {
	sorted := append([]domain.BodyEdit(nil), edits...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Start < sorted[j].Start })
	out := make([]byte, 0, len(body))
	prev := 0
	for _, e := range sorted {
		if e.Start < prev || e.End < e.Start || e.End > len(body) {
			return nil, fmt.Errorf("invalid body edit [%d:%d]", e.Start, e.End)
		}
		out = append(out, body[prev:e.Start]...)
		out = append(out, e.Replacement...)
		prev = e.End
	}
	return append(out, body[prev:]...), nil
}

// redaction walks the prompt-bearing fields of the client request formats the
// host passes to interceptors (OpenAI chat, OpenAI Responses, OpenAI image and
// video generation, Claude, Gemini and Gemini CLI). Only free-form text is rewritten; structured data such as tool
// call arguments, function responses, files and images is left untouched.
type redaction struct {
	format    domain.WireFormat
	transform func(string) ([]domain.BodyEdit, error)
	hits      []string
	edits     []domain.BodyEdit
	err       error
}

// stringValue returns the decoded text of a JSON string node.
func stringValue(v any) (string, bool) {
	s, ok := v.(*jsonString)
	if !ok {
		return "", false
	}
	return s.value, true
}

func (r *redaction) payload(m map[string]any, path string) bool {
	switch r.format {
	case domain.WireFormatOpenAIChat:
		return r.itemsField(m, "messages", path)
	case domain.WireFormatOpenAIResponses:
		a := r.contentField(m, "instructions", path)
		return r.itemsField(m, "input", path) || a
	case domain.WireFormatClaude:
		a := r.contentField(m, "system", path)
		return r.itemsField(m, "messages", path) || a
	case domain.WireFormatGemini:
		changed := r.itemsField(m, "contents", path)
		for _, key := range []string{"systemInstruction", "system_instruction"} {
			if o, ok := m[key].(*jsonObject); ok {
				changed = r.item(o.fields, key) || changed
			}
		}
		return changed
	default:
		r.err = &domain.Error{Code: domain.ErrorCodeInvalidWireFormat}
		return false
	}
}

func (r *redaction) itemsField(m map[string]any, key, path string) bool {
	path = joinPath(path, key)
	switch v := m[key].(type) {
	case *jsonString:
		return r.stringField(m, key, path)
	case *jsonArray:
		changed := false
		for i, item := range v.items {
			if itemObject, ok := item.(*jsonObject); ok {
				changed = r.item(itemObject.fields, fmt.Sprintf("%s[%d]", path, i)) || changed
			}
		}
		return changed
	}
	return false
}

// item handles a single conversation entry: an OpenAI/Claude message, an
// OpenAI Responses input item, or a Gemini content / system instruction.
func (r *redaction) item(m map[string]any, path string) bool {
	changed := r.contentField(m, "content", path)
	if r.format == domain.WireFormatOpenAIChat {
		calls, _ := jsonArrayItems(m["tool_calls"])
		for _, v := range calls {
			call, _ := v.(*jsonObject)
			fn, _ := call.field("function").(*jsonObject)
			changed = r.toolArguments(fn.field("arguments"), path+".arguments") || changed
		}
	}
	typ, _ := stringValue(m["type"])
	switch responsesItemKind(typ) {
	case responsesFunctionOutput, responsesCustomOutput:
		changed = r.contentField(m, "output", path) || changed
	case responsesCustomItem:
		changed = r.stringField(m, "input", path) || changed
	case responsesFunctionItem:
		changed = r.toolArguments(m["arguments"], joinPath(path, "arguments")) || changed
	case responsesReasoningItem:
		changed = r.contentField(m, "summary", path) || changed
	}
	if parts, ok := jsonArrayItems(m["parts"]); ok {
		changed = r.parts(parts, joinPath(path, "parts")) || changed
	}
	return changed
}

func (r *redaction) parts(parts []any, path string) bool {
	changed := false
	for i, part := range parts {
		if partObject, ok := part.(*jsonObject); ok {
			changed = r.part(partObject.fields, fmt.Sprintf("%s[%d]", path, i)) || changed
		}
	}
	return changed
}

func (r *redaction) part(m map[string]any, path string) bool {
	// Gemini thought parts are bound to a thoughtSignature; rewriting their
	// text would make the upstream reject the signature.
	if _, signed := m["thoughtSignature"]; signed {
		return false
	}
	if _, signed := m["thought_signature"]; signed {
		return false
	}
	if _, thought := m["thought"]; thought {
		return false
	}
	if r.format == domain.WireFormatGemini {
		if call, ok := m["functionCall"].(*jsonObject); ok {
			return r.argumentValues(call.field("args"), path)
		}
	}
	typ, _ := stringValue(m["type"])
	switch typ {
	case "", "text", string(responsesInputText), string(responsesOutputText), string(responsesSummaryText), string(responsesReasoningText):
		return r.stringField(m, "text", joinPath(path, "text"))
	case "tool_use":
		return r.argumentValues(m["input"], path)
	case "tool_result":
		return r.contentField(m, "content", path)
	default:
		return false
	}
}

// contentField redacts a value that is either plain text or a list of parts.
func (r *redaction) contentField(m map[string]any, key, path string) bool {
	path = joinPath(path, key)
	switch v := m[key].(type) {
	case *jsonString:
		return r.stringField(m, key, path)
	case *jsonArray:
		return r.parts(v.items, path)
	}
	return false
}

// promptField handles the image/video generation prompt (a string or a list of
// strings). Completions requests never reach interceptors in this shape: the
// host converts them to chat completions first.
func (r *redaction) promptField(m map[string]any, path string) bool {
	path = joinPath(path, "prompt")
	switch v := m["prompt"].(type) {
	case *jsonString:
		return r.stringField(m, "prompt", path)
	case *jsonArray:
		changed := false
		for i, item := range v.items {
			if text, ok := item.(*jsonString); ok {
				changed = r.text(text, fmt.Sprintf("%s[%d]", path, i)) || changed
			}
		}
		return changed
	}
	return false
}

func (r *redaction) stringField(m map[string]any, key, path string) bool {
	text, ok := m[key].(*jsonString)
	if !ok {
		return false
	}
	return r.text(text, path)
}

// text redacts one string node and records an edit replacing its raw literal.
func (r *redaction) text(node *jsonString, path string) bool {
	if r.err != nil {
		return false
	}
	result, err := r.transform(node.value)
	if err != nil {
		r.err = err
		return false
	}
	return r.record(node, path, result)
}
func (r *redaction) record(node *jsonString, path string, edits []domain.BodyEdit) bool {
	if len(edits) == 0 {
		return false
	}
	local, err := node.project(edits)
	if err != nil {
		r.err = err
		return false
	}
	r.hits = append(r.hits, path)
	r.edits = append(r.edits, local...)
	return true
}

func joinPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func (r *redaction) argumentValues(v any, path string) bool {
	before := len(r.edits)
	err := visitArgumentStrings(v, func(node *jsonString) error { r.text(node, path); return r.err })
	if err != nil {
		r.err = err
	}
	return len(r.edits) > before
}
