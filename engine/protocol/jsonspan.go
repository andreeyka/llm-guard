package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// jsonString is a decoded JSON string together with the byte range of its raw
// literal (quotes included) in the source body, so a redaction can be sent to
// the host as a localized body edit instead of a re-serialized body.
type jsonString struct {
	location   *jsonLocation
	raw        []byte
	value      string
	start, end int
}

// jsonNumber retains its exact lexeme and raw byte range for localized numeric
// edits. Embedded json.Number supplies the standard library's checked parsing.
type jsonNumber struct {
	location *jsonLocation
	json.Number
	start, end int
}

// close is the byte offset of the closing brace, where fields can be inserted
// without rewriting any existing field or whitespace.
type jsonObject struct {
	keys   []string
	names  []*jsonString // the key literals, in the order of keys
	fields map[string]any
	close  int
}

func (o *jsonObject) field(name string) any {
	if o == nil {
		return nil
	}
	return o.fields[name]
}

type jsonArray struct {
	items []any
	close int
}

func jsonArrayItems(value any) ([]any, bool) {
	array, ok := value.(*jsonArray)
	if !ok {
		return nil, false
	}
	return array.items, true
}

type jsonNull struct{ start int }

// maxJSONDepth matches encoding/json's nesting limit.
const maxJSONDepth = 10000

// errNeedsNormalize marks bodies that are valid JSON but cannot be patched in
// place safely: duplicate object keys (parsers disagree on which one wins) or
// nesting deeper than maxJSONDepth.
var errNeedsNormalize = errors.New("json body needs normalization")

var errInvalidJSON = errors.New("invalid JSON")

// encoding/json can substitute invalid UTF-8 in strings without an error.
func validJSONWire(data []byte) bool {
	return utf8.Valid(data) && json.Valid(data)
}

// parseJSONSpans preserves source positions for containers, strings, numbers and
// nulls. Numbers retain their original lexemes.
func parseJSONSpans(data []byte) (any, error) {
	return parseJSONSpansAtDepth(data, 0)
}

func parseJSONSpansAtDepth(data []byte, depth int) (any, error) {
	if !validJSONWire(data) {
		return nil, errInvalidJSON
	}
	p := &spanParser{data: data}
	v, err := p.value(depth)
	if err != nil {
		return nil, err
	}
	p.skipSpace()
	if p.pos != len(p.data) {
		return nil, fmt.Errorf("trailing data at offset %d", p.pos)
	}
	return v, nil
}

// spanParser only runs on input that already passed json.Valid, so it checks
// structure loosely and leaves strict validation to the standard library.
// Locations share prefixes, so nesting does not require copying whole paths.
type jsonLocation struct {
	parent *jsonLocation
	key    string
}

func (l *jsonLocation) pointer() string {
	var keys []string
	for ; l != nil; l = l.parent {
		keys = append(keys, l.key)
	}
	var path strings.Builder
	for i := len(keys) - 1; i >= 0; i-- {
		path.WriteByte('/')
		path.WriteString(pointerEscaper.Replace(keys[i]))
	}
	return path.String()
}

type spanParser struct {
	location *jsonLocation
	data     []byte
	pos      int
}

func (p *spanParser) skipSpace() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\r', '\n':
			p.pos++
		default:
			return
		}
	}
}

func (p *spanParser) value(depth int) (any, error) {
	if depth > maxJSONDepth {
		return nil, errNeedsNormalize
	}
	p.skipSpace()
	if p.pos >= len(p.data) {
		return nil, fmt.Errorf("unexpected end of json")
	}
	switch c := p.data[p.pos]; {
	case c == '{':
		return p.object(depth)
	case c == '[':
		return p.array(depth)
	case c == '"':
		return p.str()
	case c == 't':
		p.pos += len("true")
		return true, nil
	case c == 'f':
		p.pos += len("false")
		return false, nil
	case c == 'n':
		value := jsonNull{start: p.pos}
		p.pos += len("null")
		return value, nil
	default:
		start := p.pos
		for p.pos < len(p.data) && bytes.IndexByte([]byte("+-.0123456789eE"), p.data[p.pos]) >= 0 {
			p.pos++
		}
		return &jsonNumber{location: p.location, Number: json.Number(p.data[start:p.pos]), start: start, end: p.pos}, nil
	}
}

func (p *spanParser) object(depth int) (*jsonObject, error) {
	p.pos++ // '{'
	object := &jsonObject{fields: make(map[string]any)}
	p.skipSpace()
	for p.data[p.pos] != '}' {
		key, err := p.str()
		if err != nil {
			return nil, err
		}
		if _, dup := object.fields[key.value]; dup {
			return nil, errNeedsNormalize
		}
		p.skipSpace()
		p.pos++ // ':'
		v, err := p.child(depth, key.value)
		if err != nil {
			return nil, err
		}
		object.keys = append(object.keys, key.value)
		object.names = append(object.names, key)
		object.fields[key.value] = v
		p.skipSpace()
		if p.data[p.pos] != ',' {
			break
		}
		p.pos++
		p.skipSpace()
	}
	object.close = p.pos
	p.pos++ // '}'
	return object, nil
}

func (p *spanParser) array(depth int) (*jsonArray, error) {
	p.pos++ // '['
	array := &jsonArray{}
	p.skipSpace()
	for p.data[p.pos] != ']' {
		v, err := p.child(depth, strconv.Itoa(len(array.items)))
		if err != nil {
			return nil, err
		}
		array.items = append(array.items, v)
		p.skipSpace()
		if p.data[p.pos] != ',' {
			break
		}
		p.pos++
		p.skipSpace()
	}
	array.close = p.pos
	p.pos++ // ']'
	return array, nil
}

func (p *spanParser) child(depth int, key string) (any, error) {
	prev := p.location
	p.location = &jsonLocation{parent: prev, key: key}
	v, err := p.value(depth + 1)
	p.location = prev
	return v, err
}

func (p *spanParser) str() (*jsonString, error) {
	start := p.pos
	p.pos++ // opening quote
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case '\\':
			p.pos += 2
		case '"':
			p.pos++
			var s string
			if err := json.Unmarshal(p.data[start:p.pos], &s); err != nil {
				return nil, err
			}
			return &jsonString{location: p.location, value: s, start: start, end: p.pos, raw: p.data[start:p.pos]}, nil
		default:
			p.pos++
		}
	}
	return nil, fmt.Errorf("unterminated string at offset %d", start)
}

// encodeJSONString renders s as a JSON string literal without HTML escaping,
// matching what clients usually send.
func encodeJSONString(s string) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return "", err
	}
	return string(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))), nil
}
