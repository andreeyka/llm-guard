package protocol

import (
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"maps"
	"slices"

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

// RedactFields passes every field the wire format exposes to the model to
// visit, in wire order, and collects the edits it returns.
func (d RequestDocument) RedactFields(format domain.WireFormat, visit FieldVisitor) (RedactResult, error) {
	r := &redaction{visit: visit, format: format}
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
	format domain.WireFormat
	visit  FieldVisitor
	hits   []string
	edits  []domain.BodyEdit
	err    error
	skip   map[*jsonString]bool // provider credentials, never read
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
	if r.format == domain.WireFormatJSON {
		return r.document(m)
	}
	changed := r.members(m, path)
	return r.modelPayload(m, path) || changed
}

// modelPayload walks the members the model reads.
func (r *redaction) modelPayload(m map[string]any, path string) bool {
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
		b := r.itemsField(m, "items", path)
		return r.itemsField(m, "input", path) || a || b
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

// item walks one conversation entry through its format's registry: an
// OpenAI Chat or Claude message, an OpenAI Responses input item, or a Gemini
// content or system instruction.
func (r *redaction) item(m map[string]any, path string) bool {
	if r.format == domain.WireFormatOpenAIResponses {
		return r.responsesItem(m, path)
	}
	changed := r.contentField(m, "content", path)
	switch r.format {
	case domain.WireFormatOpenAIChat:
		changed = r.chatMessage(m, path) || changed
	case domain.WireFormatGemini:
		if parts, ok := jsonArrayItems(m["parts"]); ok {
			changed = r.parts(parts, joinPath(path, "parts")) || changed
		} else if _, null := m["parts"].(jsonNull); m["parts"] != nil && !null {
			r.invalid()
		}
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

// part walks one content part through the registry of its format. A signed
// or provider-opaque part may be read, never rewritten.
func (r *redaction) part(m map[string]any, path string) bool {
	before := len(r.edits)
	signed := m["thoughtSignature"] != nil || m["thought_signature"] != nil || m["thought"] == true || m["signature"] != nil
	defer func() {
		if signed && len(r.edits) > before {
			r.err = &domain.Error{Code: domain.ErrorCodeInvalidOpaqueComponent}
		}
	}()
	if r.format == domain.WireFormatGemini {
		return r.geminiPart(m, path)
	}
	typ, _ := stringValue(m["type"])
	handler, ok := partRegistry[r.format][typ]
	if !ok {
		r.invalid()
		return false
	}
	return handler(r, m, path)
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

// text redacts one protocol text and records edits to its raw literal.
func (r *redaction) text(node *jsonString, path string) bool {
	if r.err != nil || r.skip[node] {
		return false
	}
	before := len(r.edits)
	r.err = r.field(node, Field{Path: path, Text: node.value})
	return len(r.edits) > before
}

// field redacts a string field.
func (r *redaction) field(node *jsonString, f Field) error {
	edits, err := r.visit(f)
	if err != nil {
		return err
	}
	r.record(node, f.Path, edits)
	return r.err
}

// structure redacts a structure, which is replaced whole or not at all.
func (r *redaction) structure(f Field) error {
	edits, err := r.visit(f)
	if err != nil || len(edits) == 0 {
		return err
	}
	wire, err := f.wireEdits(edits)
	if err != nil {
		return err
	}
	r.hits = append(r.hits, f.Path)
	r.edits = append(r.edits, wire...)
	return nil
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
	r.err = fieldWalker{text: r.field, structure: r.structure}.walk(v, path, "")
	return len(r.edits) > before
}

// document reads a JSON object without a model protocol: every string value
// is user data, read in key order. Keys are names, not data.
func (r *redaction) document(m map[string]any) bool {
	changed := false
	for _, key := range slices.Sorted(maps.Keys(m)) {
		if err := visitStrings(m[key], func(n *jsonString) error {
			changed = r.text(n, n.location.pointer()) || changed
			return r.err
		}); err != nil && r.err == nil {
			r.err = err
		}
	}
	return changed
}
