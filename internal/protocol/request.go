package protocol

import (
	"llm-guard/internal/domain"

	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
)

type RedactResult struct {
	Edits []domain.BodyEdit
	Hits  []string
}
type ArgumentTransform func(path, key, text string) ([]domain.BodyEdit, error)

type RequestDocument struct {
	CoordinateAxis CoordinateAxis
	BoundingBox    BoundingBox
	// ArgumentString receives only selected tool argument leaves and their actual
	// JSON member name. Protocol metadata is never passed to this callback.
	ArgumentString ArgumentTransform
	Body           []byte
	object         *jsonObject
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
	return d.RedactFields(format, func(_ string, text string) ([]domain.BodyEdit, error) { return transform(text) })
}

func (d RequestDocument) RedactFields(format domain.WireFormat, transform func(path, text string) ([]domain.BodyEdit, error)) (RedactResult, error) {
	r := &redaction{transform: transform, format: format, coordinate: d.CoordinateAxis, box: d.BoundingBox, argumentString: d.ArgumentString}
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
	size, prev := len(body), 0
	for _, e := range sorted {
		if e.Start < prev || e.End < e.Start || e.End > len(body) {
			return nil, fmt.Errorf("invalid body edit [%d:%d]", e.Start, e.End)
		}
		change := len(e.Replacement) - (e.End - e.Start)
		if change > 0 && size > math.MaxInt-change {
			return nil, fmt.Errorf("body edits exceed maximum output size")
		}
		size += change
		prev = e.End
	}
	out := make([]byte, 0, size)
	prev = 0
	for _, e := range sorted {
		out = append(out, body[prev:e.Start]...)
		out = append(out, e.Replacement...)
		prev = e.End
	}
	return append(out, body[prev:]...), nil
}

// redaction selects protocol-defined content and records localized edits.
type redaction struct {
	coordinate     CoordinateAxis
	box            BoundingBox
	argumentString ArgumentTransform
	format         domain.WireFormat
	transform      func(string, string) ([]domain.BodyEdit, error)
	hits           []string
	edits          []domain.BodyEdit
	err            error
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
	r.descriptions(m["tools"], joinPath(path, "tools"))
	switch r.format {
	case domain.WireFormatOpenAIChat:
		return r.itemsField(m, "messages", path)
	case domain.WireFormatOpenAIResponses:
		format := object(m["text"]).field("format")
		if str(object(format).field("type")) == "json_schema" {
			r.descriptions(format, joinPath(joinPath(path, "text"), "format"))
		}
		a := r.contentField(m, "instructions", path)
		return r.itemsField(m, "input", path) || a
	case domain.WireFormatClaude:
		a := r.contentField(m, "system", path)
		return r.itemsField(m, "messages", path) || a
	case domain.WireFormatGemini:
		changed := r.itemsField(m, "contents", path)
		for _, key := range []string{"systemInstruction", "system_instruction"} {
			if o, ok := m[key].(*jsonObject); ok {
				changed = r.item(o.fields, joinPath(path, key)) || changed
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
		if key != "input" {
			r.invalid()
			return false
		}
		return r.stringField(m, key, path)
	case *jsonArray:
		changed := false
		for i, item := range v.items {
			if itemObject, ok := item.(*jsonObject); ok {
				changed = r.item(itemObject.fields, indexPath(path, i)) || changed
			} else {
				r.invalid()
			}
		}
		return changed
	}
	if m[key] != nil {
		r.invalid()
	}
	return false
}

// item handles a single conversation entry: an OpenAI/Claude message, an
// OpenAI Responses input item, or a Gemini content / system instruction.
func (r *redaction) item(m map[string]any, path string) bool {
	changed := r.contentField(m, "content", path)
	if r.format == domain.WireFormatOpenAIChat {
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
	}
	typ, _ := stringValue(m["type"])
	switch itemKind(typ, m["action"]) {
	case responsesFunctionOutput, responsesCustomOutput:
		changed = r.contentField(m, "output", path) || changed
	case responsesCustomItem:
		changed = r.stringField(m, "input", joinPath(path, "input")) || changed
	case responsesFunctionItem:
		changed = r.toolArguments(m["arguments"], joinPath(path, "arguments")) || changed
	case responsesActionItem:
		if r.err == nil {
			r.err = visitToolAction(m["action"], func(n *jsonString) error {
				changed = r.text(n, n.location.pointer()) || changed
				return r.err
			})
		}
	case responsesAdditionalTool:
		r.descriptions(m["tools"], joinPath(path, "tools"))
	case responsesReasoningItem:
		changed = r.contentField(m, "summary", path) || changed
	}
	if m["parts"] != nil && object(m["parts"]) != nil {
		r.invalid()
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
			changed = r.part(partObject.fields, indexPath(path, i)) || changed
		} else {
			r.invalid()
		}
	}
	return changed
}

func (r *redaction) part(m map[string]any, path string) bool {
	before := len(r.edits)
	signed := m["thoughtSignature"] != nil || m["thought_signature"] != nil || m["thought"] == true || m["signature"] != nil
	defer func() {
		if signed && len(r.edits) > before {
			r.err = &domain.Error{Code: domain.ErrorCodeInvalidOpaqueComponent}
		}
	}()
	if r.format == domain.WireFormatGemini {
		for _, key := range []string{"functionCall", "function_call", "functionResponse", "function_response"} {
			if m[key] == nil {
				continue
			}
			field := "args"
			if key == "functionResponse" || key == "function_response" {
				field = "response"
			}
			obj, ok := m[key].(*jsonObject)
			if !ok {
				r.invalid()
				return false
			}
			if obj.field(field) == nil && field == "args" {
				return false
			}
			if _, ok := obj.field(field).(*jsonObject); !ok {
				r.invalid()
				return false
			}
			return r.argumentValues(obj.field(field), joinPath(joinPath(path, key), field))
		}
	}
	typ, _ := stringValue(m["type"])
	switch typ {
	case "", "text", string(responsesInputText), string(responsesOutputText), string(responsesSummaryText), string(responsesReasoningText):
		return r.stringField(m, "text", joinPath(path, "text"))
	case "tool_use":
		if _, ok := m["input"].(*jsonObject); !ok {
			r.invalid()
			return false
		}
		return r.argumentValues(m["input"], joinPath(path, "input"))
	case "thinking":
		return r.stringField(m, "thinking", joinPath(path, "thinking"))
	case "tool_result":
		return r.contentField(m, "content", path)
	default:
		return false
	}
}

// contentField redacts a value that is either plain text or a list of parts.
func (r *redaction) contentField(m map[string]any, key, path string) bool {
	return r.content(m[key], joinPath(path, key))
}

func (r *redaction) content(value any, path string) bool {
	switch v := value.(type) {
	case *jsonString:
		return r.text(v, path)
	case *jsonArray:
		return r.parts(v.items, path)
	case nil, jsonNull:
	default:
		r.invalid()
	}
	return false
}

func (r *redaction) stringField(m map[string]any, key, path string) bool {
	text, ok := m[key].(*jsonString)
	if !ok {
		if m[key] != nil {
			r.invalid()
		}
		return false
	}
	return r.text(text, path)
}

// text redacts one string node and records an edit replacing its raw literal.
func (r *redaction) text(node *jsonString, path string) bool {
	if r.err != nil {
		return false
	}
	result, err := r.transform(path, node.value)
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

var pointerEscaper = strings.NewReplacer("~", "~0", "/", "~1")

func joinPath(path, key string) string {
	return path + "/" + pointerEscaper.Replace(key)
}
func indexPath(path string, index int) string { return path + "/" + strconv.Itoa(index) }

func (r *redaction) argumentValues(v any, path string) bool {
	if r.err != nil {
		return false
	}
	before := len(r.edits)
	visit := func(n *jsonString, path string) error {
		if r.argumentString == nil || n.location == nil {
			r.text(n, path)
		} else {
			edits, err := r.argumentString(path, n.location.key, n.value)
			if err != nil {
				return err
			}
			r.record(n, path, edits)
		}
		return r.err
	}
	if r.coordinate == nil {
		r.err = walkStrings(v, path, visit)
	} else {
		r.err = visitPointArguments(v, path, pointGroup{}, visit, r.numericAxis, r.numericBox)
	}
	return len(r.edits) > before
}
