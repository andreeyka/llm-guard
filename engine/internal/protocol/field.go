package protocol

import (
	"strconv"
	"strings"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/geocoord"
)

// Field is one value that the rules read: a text the wire format selects, a
// string in tool arguments together with the member that holds it, or a
// structure the protocol assembles from JSON numbers.
type Field struct {
	Path string
	// Immutable selects rules applicable to values that cannot be rewritten.
	Immutable bool
	// Key is the JSON member that holds a tool argument value. A value inside
	// an array belongs to the member that holds the array.
	Key string
	// Structure is set for a value assembled from JSON numbers.
	Structure domain.Structure
	// Text is what the rules read; for a structure, its rendering.
	Text string
	// parts are the JSON numbers of a structure, ordered by their place in Text.
	parts []fieldPart
}

// FieldVisitor receives each field and returns edits in Text coordinates.
type FieldVisitor func(Field) ([]domain.BodyEdit, error)

// Part is one JSON number of a structure.
type Part struct {
	Path, Text string
}

type fieldPart struct {
	node *jsonNumber
	path string
	// component is the index of the number in Text. Synonyms such as lat and
	// latitude share a component, so one replacement updates both.
	component int
	span      domain.Span
	longitude bool
}

// Parts returns the numbers of a structure in the order of their edits.
func (f Field) Parts() []Part {
	parts := make([]Part, len(f.parts))
	for i, p := range f.parts {
		parts[i] = Part{Path: p.path, Text: p.node.String()}
	}
	return parts
}

// Distribute replaces a whole structure. The replacement must have the shape
// of Text, such as "10.7286, -56.9870" for a point, and numbers within range.
// It returns one edit per part; a structure is never replaced in part.
func (f Field) Distribute(replacement string) ([]domain.BodyEdit, bool) {
	values, ok := f.values(replacement)
	if !ok {
		return nil, false
	}
	edits := make([]domain.BodyEdit, len(f.parts))
	for i, p := range f.parts {
		edits[i] = domain.BodyEdit{Start: int(p.span.Start), End: int(p.span.End), Replacement: values[i]}
	}
	return edits, true
}

// Zero is the irreversible rendering of a structure: every number is 0.
func (f Field) Zero() string { return geocoord.MapNumbers(f.Text, func(string) string { return "0" }) }

// values maps a rendering of this structure to one number per part. The
// rendering must keep the separators of Text: "#, #" for a point.
func (f Field) values(text string) ([]string, bool) {
	shape := func(s string) string { return geocoord.MapNumbers(s, func(string) string { return "#" }) }
	if shape(text) != shape(f.Text) {
		return nil, false
	}
	numbers := geocoord.Numbers(text)
	values := make([]string, len(f.parts))
	for i, p := range f.parts {
		if !validAxis(numbers[p.component], p.longitude) {
			return nil, false
		}
		values[i] = numbers[p.component]
	}
	return values, true
}

// wireEdits checks edits from a FieldVisitor and moves them onto the numbers.
func (f Field) wireEdits(edits []domain.BodyEdit) ([]domain.BodyEdit, error) {
	if len(edits) != len(f.parts) {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	wire := make([]domain.BodyEdit, len(edits))
	for i, e := range edits {
		p := f.parts[i]
		if e.Start != int(p.span.Start) || e.End != int(p.span.End) || !validAxis(e.Replacement, p.longitude) {
			return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
		wire[i] = domain.BodyEdit{Start: p.node.start, End: p.node.end, Replacement: e.Replacement}
	}
	return wire, nil
}

// component is one number of a structure, with every node that spells it.
type component struct {
	nodes     []*jsonNumber
	paths     []string
	longitude bool
}

func (c *component) add(node *jsonNumber, path string) {
	c.nodes = append(c.nodes, node)
	c.paths = append(c.paths, path)
}

// newStructure renders components joined by separators, for example
// "lat, lon". Every number must be a valid coordinate for its axis.
func newStructure(kind domain.Structure, path string, separators []string, components ...component) (Field, bool) {
	var text strings.Builder
	f := Field{Path: path, Structure: kind}
	for i, c := range components {
		if len(c.nodes) == 0 || !validAxis(c.nodes[0].String(), c.longitude) {
			return Field{}, false
		}
		if i > 0 {
			text.WriteString(separators[i-1])
		}
		start := text.Len()
		text.WriteString(c.nodes[0].String())
		span := domain.Span{Start: domain.ByteOffset(start), End: domain.ByteOffset(text.Len())}
		for j, node := range c.nodes {
			f.parts = append(f.parts, fieldPart{node: node, path: c.paths[j], component: i, span: span, longitude: c.longitude})
		}
	}
	f.Text = text.String()
	return f, true
}

func validAxis(s string, longitude bool) bool {
	limit := 90.0
	if longitude {
		limit = 180
	}
	n, err := strconv.ParseFloat(s, 64)
	return err == nil && n >= -limit && n <= limit && validJSONWire([]byte(s))
}

// PartSpans returns, for a structure, the byte range of each of its numbers
// in the JSON text that holds them, in the order of Parts.
func (f Field) PartSpans() []domain.Span {
	spans := make([]domain.Span, len(f.parts))
	for i, p := range f.parts {
		spans[i] = domain.Span{Start: domain.ByteOffset(p.node.start), End: domain.ByteOffset(p.node.end)}
	}
	return spans
}
