package protocol

import (
	"cmp"
	"errors"
	"llm-guard/internal/domain"
	"slices"
	"unicode/utf8"
)

// project translates sorted decoded byte ranges through a JSON literal, escaping
// only their replacements. Raw spellings on either side survive every layer.
func (n *jsonString) project(edits []domain.BodyEdit) ([]domain.BodyEdit, error) {
	if len(edits) == 0 {
		return nil, nil
	}
	edits = slices.Clone(edits)
	slices.SortFunc(edits, func(a, b domain.BodyEdit) int { return cmp.Compare(a.Start, b.Start) })
	raw, decoded := 1, 0
	advance := func(to int) error {
		for decoded < to && raw < len(n.raw)-1 {
			_, width := utf8.DecodeRuneInString(n.value[decoded:])
			step := width
			if n.raw[raw] == '\\' {
				step = 2
				if n.raw[raw+1] == 'u' {
					step = 6
					if width == 4 {
						step = 12
					}
				}
			}
			decoded += width
			raw += step
		}
		if decoded != to || raw >= len(n.raw) {
			return errors.New("invalid decoded string offset")
		}
		return nil
	}
	for i, e := range edits {
		if err := advance(e.Start); err != nil {
			return nil, err
		}
		start := raw
		if err := advance(e.End); err != nil {
			return nil, err
		}
		replacement, err := encodeJSONString(e.Replacement)
		if err != nil {
			return nil, err
		}
		edits[i] = domain.BodyEdit{Start: n.start + start, End: n.start + raw, Replacement: replacement[1 : len(replacement)-1]}
	}
	return edits, nil
}
