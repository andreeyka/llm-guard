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
	root   any
	object *jsonObject
}

func PrepareRequestDocument(body []byte) (RequestDocument, error) {
	root, err := parseJSONSpans(body)
	if err != nil {
		return RequestDocument{}, err
	}
	switch v := root.(type) {
	case *jsonObject:
		return RequestDocument{Body: body, root: v, object: v}, nil
	case *jsonArray:
		return RequestDocument{Body: body, root: v}, nil
	default:
		return RequestDocument{}, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
}

// IsObject reports whether the parsed JSON document has an object root.
func (d RequestDocument) IsObject() bool { return d.object != nil }

// RedactFields passes every field the wire format exposes to the model to
// visit, in wire order, and collects the edits it returns.
func (d RequestDocument) RedactFields(format domain.WireFormat, visit FieldVisitor) (RedactResult, error) {
	r := &redaction{visit: visit, format: format}
	if format == domain.WireFormatJSON {
		switch v := d.root.(type) {
		case *jsonObject:
			r.document(v.fields)
		case *jsonArray:
			r.documentArray(v)
		default:
			return RedactResult{}, &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
	} else if format.IsOTLP() {
		if d.object == nil {
			return RedactResult{}, &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
		r.document(d.object.fields)
	} else {
		if d.object == nil {
			return RedactResult{}, &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
		r.payload(d.object, "")
	}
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
	// restore selects response mode: reuse shapes without request validation.
	restore *responseRestorer
	hits    []string
	edits   []domain.BodyEdit
	err     error
	skip    map[*jsonString]bool // provider credentials, never read
}

// stringValue returns the decoded text of a JSON string node.
func stringValue(v any) (string, bool) {
	s, ok := v.(*jsonString)
	if !ok {
		return "", false
	}
	return s.value, true
}

func (r *redaction) payload(o *jsonObject, path string) bool {
	m := o.fields
	if r.format == domain.WireFormatJSON || r.format.IsOTLP() {
		return r.document(m)
	}
	changed := r.members(o, path)
	return r.modelPayload(m, path) || changed
}

// conversationOrder preserves fragment-cache evaluation order. Selection and
// validation live solely in requestMembers, shared with the full walker.
var conversationOrder = map[domain.WireFormat][]string{
	domain.WireFormatOpenAIChat:      {"tools", "messages"},
	domain.WireFormatOpenAIResponses: {"tools", "text", "instructions", "items", "input"},
	domain.WireFormatClaude:          {"tools", "system", "messages"},
	domain.WireFormatGemini:          {"tools", "contents"},
}

func (r *redaction) modelPayload(m map[string]any, path string) bool {
	order, ok := conversationOrder[r.format]
	if !ok {
		r.err = &domain.Error{Code: domain.ErrorCodeInvalidWireFormat}
		return false
	}
	changed := false
	for _, key := range order {
		if m[key] != nil {
			r.immutableText(key, memberPath(joinPath(path, key)))
			changed = requestMembers[r.format][key](r, m, path) || changed
		}
	}
	return changed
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
				changed = r.item(itemObject, indexPath(path, i)) || changed
			} else {
				r.invalid()
			}
		}
		return changed
	}
	if _, null := m[key].(jsonNull); m[key] != nil && !null {
		r.invalid()
	}
	return false
}

// item walks one conversation entry through its format's registry: an
// OpenAI Chat or Claude message, an OpenAI Responses input item, or a Gemini
// content or system instruction.
func (r *redaction) item(o *jsonObject, path string) bool {
	switch r.format {
	case domain.WireFormatOpenAIResponses:
		return r.responsesItem(o, path)
	case domain.WireFormatOpenAIChat:
		return r.object(chatMessageShape, o, path)
	case domain.WireFormatClaude:
		return r.object(claudeMessageShape, o, path)
	case domain.WireFormatGemini:
		return r.object(geminiContent, o, path)
	default:
		r.invalid()
		return false
	}
}

func (r *redaction) parts(parts []any, path string) bool {
	changed := false
	for i, part := range parts {
		if partObject, ok := part.(*jsonObject); ok {
			changed = r.part(partObject, indexPath(path, i)) || changed
		} else {
			r.invalid()
		}
	}
	return changed
}

// part walks one content part through the registry of its format. A signed
// or provider-opaque part may be read, never rewritten.
func (r *redaction) part(o *jsonObject, path string) bool {
	m := o.fields
	before := len(r.edits)
	signed := signedPart(r.format, o)
	if signed && r.restore != nil {
		return false
	}
	defer func() {
		if signed && len(r.edits) > before {
			r.err = &domain.Error{Code: domain.ErrorCodeInvalidOpaqueComponent}
		}
	}()
	if r.format == domain.WireFormatGemini {
		return r.geminiPart(o, path)
	}
	typ, _ := stringValue(m["type"])
	handler, ok := partRegistry[r.format][typ]
	if !ok {
		if r.restore != nil {
			return r.readWholeValue(o, path, "")
		}
		r.invalid()
		return false
	}
	if r.restore != nil {
		handler = r.restore.partShape(r.format, typ, handler)
	}
	return r.object(handler, o, path)
}

// Signed parts must not be rewritten or assigned a restoring stream lane.
func signedPart(format domain.WireFormat, part *jsonObject) bool {
	return format == domain.WireFormatGemini && (part.field("thoughtSignature") != nil || part.field("thought_signature") != nil || part.field("thought") == true) ||
		format == domain.WireFormatClaude && str(part.field("type")) == "thinking" && part.field("signature") != nil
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
		if _, null := m[key].(jsonNull); m[key] != nil && !null {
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
	if r.err != nil {
		return r.err
	}
	if r.restore != nil {
		return r.restore.textAt(node, f.Path)
	}
	if r.visit == nil {
		return nil
	}
	edits, err := r.visit(f)
	if err != nil {
		return err
	}
	r.record(node, f.Path, edits)
	return r.err
}

// structure redacts a structure, which is replaced whole or not at all.
func (r *redaction) structure(f Field) error {
	if r.err != nil {
		return r.err
	}
	if r.restore != nil {
		return r.restore.structure(f)
	}
	if r.visit == nil {
		return nil
	}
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

func (r *redaction) argumentValues(v any, path string) bool { return r.readWholeValue(v, path, "") }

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

// documentArray reads a JSON array without a model protocol: every string
// value is user data, read in wire order. Nested object keys are not data.
func (r *redaction) documentArray(a *jsonArray) bool {
	changed := false
	if err := visitStrings(a, func(n *jsonString) error {
		changed = r.text(n, n.location.pointer()) || changed
		return r.err
	}); err != nil && r.err == nil {
		r.err = err
	}
	return changed
}

// memberPath distinguishes a key literal from the value it names. The reserved
// ~key segment cannot collide with a JSON pointer, where literal ~ is ~0.
func memberPath(path string) string { return path + "/~key" }
