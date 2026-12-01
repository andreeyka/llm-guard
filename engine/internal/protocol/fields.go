package protocol

import (
	"errors"
	"strings"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

func (r *redaction) invalid() {
	if r.restore == nil {
		r.err = &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
}

// fieldWalker enumerates the fields of a JSON value: each string with the
// member that holds it, and each structure. Other numbers carry no text.
type fieldWalker struct {
	text      func(*jsonString, Field) error
	structure func(Field) error
	// member, when set, also receives every member name.
	member func(path, key string) error
}

func (w fieldWalker) walk(v any, path, key string) error {
	switch v := v.(type) {
	case *jsonObject:
		return w.object(v, path)
	case *jsonArray:
		for i, item := range v.items {
			if err := w.walk(item, indexPath(path, i), key); err != nil {
				return err
			}
		}
	case *jsonString:
		return w.text(v, Field{Path: path, Key: key, Text: v.value})
	}
	return nil
}

func (w fieldWalker) object(o *jsonObject, path string) error {
	point, claimed, ok := pointOf(o, path)
	if ok {
		if err := w.structure(point); err != nil {
			return err
		}
	}
	kind := str(o.field("type"))
	depth, geometry := geometryDepth[kind]
	for _, key := range o.keys {
		child, at := o.field(key), joinPath(path, key)
		if w.member != nil {
			if err := w.member(at, key); err != nil {
				return err
			}
		}
		switch {
		case claimed[key]:
			continue
		case key == "bbox" && geoObject(kind):
			if box, ok := boxOf(child, at); ok {
				if err := w.structure(box); err != nil {
					return err
				}
				continue
			}
		case key == "coordinates" && geometry:
			if err := w.geometry(child, at, depth); err != nil {
				return err
			}
			continue
		}
		if err := w.walk(child, at, key); err != nil {
			return err
		}
	}
	return nil
}

func (w fieldWalker) geometry(v any, path string, depth int) error {
	if items, ok := jsonArrayItems(v); ok && depth > 0 {
		for i, item := range items {
			if err := w.geometry(item, indexPath(path, i), depth-1); err != nil {
				return err
			}
		}
		return nil
	}
	if position, ok := positionOf(v, path); ok {
		return w.structure(position)
	}
	return w.walk(v, path, "coordinates")
}

// ErrOpaque reports a value that no rule can read, such as inline binary
// data or a signature.
var ErrOpaque = errors.New("opaque value")

// Members that carry binary or signed content outside the text rules.
var opaqueMembers = map[string]bool{
	"inlinedata": true, "inline_data": true, "image_url": true, "file_data": true, "data": true,
	"encrypted_content": true, "signature": true, "thoughtsignature": true, "thought_signature": true,
}

// maxNestedJSON bounds how deep VisitJSON follows strings that hold JSON.
const maxNestedJSON = 4

// VisitJSON enumerates every field of an arbitrary JSON document: member
// names, strings, structures, and the fields of strings that hold JSON. It
// returns ErrOpaque for content that rules cannot read.
func VisitJSON(raw []byte, visit func(Field) error) error {
	root, err := parseJSONSpans(raw)
	if err != nil {
		return err
	}
	var w fieldWalker
	depth := 0
	w = fieldWalker{
		structure: visit,
		member: func(path, key string) error {
			if opaqueMembers[strings.ToLower(key)] {
				return ErrOpaque
			}
			return visit(Field{Path: path, Text: key})
		},
		text: func(_ *jsonString, f Field) error {
			if strings.HasPrefix(f.Text, "data:") {
				return ErrOpaque
			}
			if err := visit(f); err != nil {
				return err
			}
			nested := strings.TrimSpace(f.Text)
			if nested == "" || nested[0] != '{' && nested[0] != '[' || !validJSONWire([]byte(nested)) {
				return nil
			}
			if depth == maxNestedJSON {
				return ErrOpaque
			}
			inner, err := parseJSONSpans([]byte(nested))
			if err != nil {
				return err
			}
			depth++
			defer func() { depth-- }()
			return w.walk(inner, f.Path, f.Key)
		},
	}
	return w.walk(root, "", "")
}

// schemaKeywords separates syntax and subschemas from model-readable data.
// Unknown keywords are read whole; property names remain immutable syntax.
type schemaKind uint8

const (
	schemaSyntax schemaKind = iota + 1
	schemaChild
	schemaMap
	schemaScalar
	schemaToken
	schemaMediaType
	schemaDependencies
)

var schemaKeywords = func() map[string]schemaKind {
	m := map[string]schemaKind{}
	for _, k := range []string{"$ref", "$dynamicRef", "$recursiveRef", "$schema", "$id", "id", "$anchor", "$dynamicAnchor", "$recursiveAnchor", "$vocabulary", "pattern", "required", "dependentRequired", "propertyOrdering", "property_ordering"} {
		m[k] = schemaSyntax
	}
	for _, k := range []string{"minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf", "minLength", "maxLength", "minItems", "maxItems", "uniqueItems", "minContains", "maxContains", "minProperties", "maxProperties", "readOnly", "writeOnly", "deprecated", "nullable"} {
		m[k] = schemaScalar
	}
	for _, k := range []string{"type", "format", "contentEncoding"} {
		m[k] = schemaToken
	}
	m["contentMediaType"] = schemaMediaType
	for _, k := range []string{"items", "prefixItems", "additionalItems", "contains", "additionalProperties", "unevaluatedItems", "unevaluatedProperties", "propertyNames", "allOf", "anyOf", "oneOf", "not", "if", "then", "else", "contentSchema"} {
		m[k] = schemaChild
	}
	for _, k := range []string{"properties", "patternProperties", "$defs", "definitions", "dependentSchemas"} {
		m[k] = schemaMap
	}
	m["dependencies"] = schemaDependencies
	return m
}()

func schemaOf(key string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		before := len(r.edits)
		r.schema(m[key], joinPath(path, key))
		return len(r.edits) > before
	}
}

func (r *redaction) schema(v any, path string) {
	if r.err != nil {
		return
	}
	switch v := v.(type) {
	case *jsonObject:
		for _, key := range v.keys {
			p, child := joinPath(path, key), v.fields[key]
			r.immutableText(key, memberPath(p))
			switch schemaKeywords[key] {
			case schemaSyntax:
				r.immutableValue(child, p)
			case schemaScalar:
				scalar(key)(r, v.fields, path)
			case schemaToken:
				token(key)(r, v.fields, path)
			case schemaMediaType:
				mediaType(key)(r, v.fields, path)
			case schemaChild:
				r.schema(child, p)
			case schemaMap, schemaDependencies:
				if entries, ok := child.(*jsonObject); ok {
					for _, name := range entries.keys {
						at := joinPath(p, name)
						r.immutableText(name, memberPath(at))
						if schemaKeywords[key] == schemaDependencies {
							r.schemaDependency(entries.fields[name], at)
						} else {
							r.schema(entries.fields[name], at)
						}
					}
				} else {
					r.schema(child, p)
				}
			default:
				r.readWholeValue(child, p, key)
			}
		}
	case *jsonArray:
		for i, child := range v.items {
			r.schema(child, indexPath(path, i))
		}
	case nil, jsonNull, bool:
		// Null stands for an absent optional schema; booleans are schemas.
	default:
		r.invalid()
	}
}

// Legacy dependencies allows arrays of arbitrary property names, not schemas.
func (r *redaction) schemaDependency(v any, path string) {
	if names, ok := v.(*jsonArray); ok {
		for i, name := range names.items {
			if n, ok := name.(*jsonString); ok {
				r.immutableText(n.value, indexPath(path, i))
			} else {
				r.invalid()
			}
		}
		return
	}
	r.schema(v, path)
}

// Hosted tool calls can be replayed as input. Their action contains payload
// strings alongside structural type discriminators and link identifiers.
func visitToolAction(v any, visit func(*jsonString) error) error {
	if v == nil {
		return nil
	}
	action, ok := v.(*jsonObject)
	if !ok {
		return &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	return visitStrings(action, func(n *jsonString) error {
		switch n.location.key {
		case "id", "type", "call_id":
			return nil
		default:
			return visit(n)
		}
	})
}

// visitStrings visits every string leaf of a value in wire order.
func visitStrings(value any, visit func(*jsonString) error) error {
	switch value := value.(type) {
	case *jsonObject:
		for _, key := range value.keys {
			if err := visitStrings(value.field(key), visit); err != nil {
				return err
			}
		}
	case *jsonArray:
		for _, child := range value.items {
			if err := visitStrings(child, visit); err != nil {
				return err
			}
		}
	case *jsonString:
		return visit(value)
	}
	return nil
}
