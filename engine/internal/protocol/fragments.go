package protocol

import (
	"context"
	"errors"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"strconv"
)

// RequestFragment is one independently redactable value of a validated request.
// Index is negative for whole sections such as tools or instructions.
type RequestFragment struct {
	Field      string
	Index      int
	Start, End int
}

func (f RequestFragment) Path() string {
	if f.Index < 0 {
		return "/" + f.Field
	}
	return "/" + f.Field + "/" + strconv.Itoa(f.Index)
}

// VisitRequestFragments selects the same fields, in the same evaluation order, as
// redaction.payload. It returns false before calling visit for unfamiliar envelopes.
// Array elements are visited lazily so clean, tiny messages cost constant iterator space.
func VisitRequestFragments(ctx context.Context, format domain.WireFormat, body []byte, visit func(RequestFragment) error) (bool, error) {
	var messages, instruction string
	switch format {
	case domain.WireFormatOpenAIResponses:
		messages, instruction = "input", "instructions"
	case domain.WireFormatClaude:
		messages, instruction = "messages", "system"
	default:
		return false, nil
	}
	if !validJSONWire(body) {
		return false, nil
	}
	p := spanParser{data: body}
	p.skipSpace()
	if body[p.pos] != '{' {
		return false, nil
	}
	p.pos++
	p.skipSpace()
	var tools, system, items RequestFragment
	var seen uint8
	for body[p.pos] != '}' {
		startKey := p.pos + 1
		p.pos = fragmentStringEnd(body, p.pos)
		key := string(body[startKey : p.pos-1])
		p.skipSpace()
		p.pos++ // colon
		p.skipSpace()
		start := p.pos
		var bit uint8
		var dst *RequestFragment
		switch key {
		case messages:
			bit, dst = 1, &items
			if body[start] != '[' {
				return false, nil
			}
		case instruction:
			bit, dst = 2, &system
		case "tools":
			bit, dst = 4, &tools
		case "model":
			bit = 8
			if body[start] != '"' {
				return false, nil
			}
		case "stream", "store":
			bit = 16
			if key == "store" {
				bit = 32
			}
			if body[start] != 't' && body[start] != 'f' {
				return false, nil
			}
		case "max_tokens":
			bit = 64
			if body[start] != '-' && (body[start] < '0' || body[start] > '9') {
				return false, nil
			}
		default:
			return false, nil
		}
		if seen&bit != 0 {
			return false, nil
		}
		seen |= bit
		p.pos = fragmentValueEnd(body, start)
		if key == "model" && !identifierText(string(body[start+1:p.pos-1])) {
			return false, nil
		}
		if dst != nil {
			*dst = RequestFragment{Field: key, Index: -1, Start: start, End: p.pos}
		}
		p.skipSpace()
		if body[p.pos] == ',' {
			p.pos++
			p.skipSpace()
		}
	}
	if items.Field == "" {
		return false, nil
	}
	// Whole-document masking validates every JSON object before visiting the
	// text fields. Later unconditional schema errors can also override a failed
	// callback. On rejection finish only the structural checks on the tail.
	var rejected error
	next := func(f RequestFragment) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if rejected == nil {
			rejected = visit(f)
		} else {
			rejected = f.FinishValidation(format, body[f.Start:f.End], rejected)
		}
		if errors.Is(rejected, errNeedsNormalize) {
			return rejected
		}
		return nil
	}
	for _, sec := range [...]RequestFragment{tools, system} {
		if sec.Field != "" {
			if err := next(sec); err != nil {
				return true, err
			}
		}
	}
	p.pos = items.Start + 1
	p.skipSpace()
	for index := 0; body[p.pos] != ']'; index++ {
		start := p.pos
		p.pos = fragmentValueEnd(body, start)
		if err := next(RequestFragment{Field: messages, Index: index, Start: start, End: p.pos}); err != nil {
			return true, err
		}
		p.skipSpace()
		if body[p.pos] == ',' {
			p.pos++
			p.skipSpace()
		}
	}
	return true, rejected
}

// Both scanners only run on values verified by validJSONWire.
func fragmentStringEnd(b []byte, pos int) int {
	for pos++; ; pos++ {
		switch b[pos] {
		case '\\':
			pos++
		case '"':
			return pos + 1
		}
	}
}

func fragmentValueEnd(b []byte, pos int) int {
	if b[pos] == '"' {
		return fragmentStringEnd(b, pos)
	}
	depth := 0
	for ; pos < len(b); pos++ {
		switch b[pos] {
		case '"':
			pos = fragmentStringEnd(b, pos) - 1
		case '{', '[':
			depth++
		case '}', ']':
			if depth == 0 {
				return pos
			}
			depth--
			if depth == 0 {
				return pos + 1
			}
		case ',', ' ', '\t', '\n', '\r':
			if depth == 0 {
				return pos
			}
		}
	}
	return pos
}

// RedactFields verifies this fragment, including duplicate keys at any depth,
// and returns edits and paths relative to its source bytes. A validated hit
// can subsequently move to another array position without re-parsing it.
func (f RequestFragment) RedactFields(format domain.WireFormat, raw []byte, visit FieldVisitor) ([]domain.BodyEdit, error) {
	r := redaction{format: format, visit: visit}
	err := f.walk(raw, &r)
	return r.edits, err
}

// FinishValidation continues the stock redaction walker after a rejected
// operation. It still checks wire object keys and unconditional schema errors.
// A walker with a recorded error never calls the text transformer.
func (f RequestFragment) FinishValidation(format domain.WireFormat, raw []byte, cause error) error {
	r := redaction{format: format, err: cause}
	return f.walk(raw, &r)
}

func (f RequestFragment) walk(raw []byte, r *redaction) error {
	depth := 1
	if f.Index >= 0 {
		depth++
	}
	value, err := parseJSONSpansAtDepth(raw, depth)
	if err != nil {
		return err
	}
	switch {
	case f.Index >= 0:
		item, ok := value.(*jsonObject)
		if !ok {
			return &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
		r.item(item, "")
	case f.Field == "tools":
		r.descriptions(value, "")
	case f.Field == "instructions", f.Field == "system":
		r.content(value, "")
	default:
		return &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	return r.err
}
