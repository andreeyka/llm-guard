package protocol

import (
	"cmp"
	"math"
	"slices"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

const (
	maxProtoDepth    = 64
	maxProtoFieldNum = (1 << 29) - 1
)

// ProtoSpan holds the exact byte coordinates of one replacement in both the
// input protobuf payload (Source) and the rewritten output payload (Result).
type ProtoSpan struct {
	Source domain.Span
	Result domain.Span
}

// ProtoRedactResult is the output of RedactOTLPProtobuf.
type ProtoRedactResult struct {
	Body    []byte
	Changed bool
	Spans   []ProtoSpan
}

// RedactOTLPProtobuf walks an OTLP v1 protobuf payload according to its schema,
// passes every string field to visit with canonical protojson paths, and
// rewrites enclosing length-delimited messages when any string changes.
// Unknown length-delimited fields, non-empty AnyValue.bytes_value and findings
// inside immutable strings fail closed with ErrorCodeUnsupportedInput.
func RedactOTLPProtobuf(format domain.WireFormat, body []byte, budget *domain.WorkBudget, visit FieldVisitor) (ProtoRedactResult, error) {
	root := otlpRootMessage(format)
	if root == nil {
		return ProtoRedactResult{}, &domain.Error{Code: domain.ErrorCodeInvalidWireFormat}
	}
	rw := protoRewriter{visit: visit, budget: budget, outSize: int64(len(body))}
	if err := rw.checkOutput(int64(len(body))); err != nil {
		return ProtoRedactResult{}, err
	}
	out, changed, spans, err := rw.message(root, body, "", 0, 0)
	if err != nil {
		return ProtoRedactResult{}, err
	}
	if err := rw.checkOutput(int64(len(out))); err != nil {
		return ProtoRedactResult{}, err
	}
	return ProtoRedactResult{Body: out, Changed: changed, Spans: spans}, nil
}

// VisitOTLPProtobuf enumerates every string field (mutable and immutable) of
// an OTLP v1 protobuf payload in wire order, with canonical protojson paths.
func VisitOTLPProtobuf(format domain.WireFormat, body []byte, visit func(Field) error) error {
	_, err := RedactOTLPProtobuf(format, body, nil, func(f Field) ([]domain.BodyEdit, error) {
		if visit == nil {
			return nil, nil
		}
		return nil, visit(f)
	})
	return err
}

type protoRewriter struct {
	visit   FieldVisitor
	budget  *domain.WorkBudget
	outSize int64
}

func (rw *protoRewriter) checkOutput(size int64) error {
	if rw.budget == nil {
		return nil
	}
	if size < 0 || size > math.MaxInt {
		return rw.budget.CheckOutput(math.MaxInt)
	}
	return rw.budget.CheckOutput(int(size))
}

func (rw *protoRewriter) accountDelta(delta int64) error {
	if delta > 0 && rw.outSize > math.MaxInt64-delta {
		rw.outSize = math.MaxInt64
	} else {
		rw.outSize += delta
	}
	return rw.checkOutput(rw.outSize)
}

func (rw *protoRewriter) message(msg *protoMessage, src []byte, path string, base int, depth int) ([]byte, bool, []ProtoSpan, error) {
	var (
		out    []byte
		spans  []ProtoSpan
		counts map[uint64]int
		pos    int
	)
	copyPrefix := func(fieldStart int) {
		if out != nil {
			return
		}
		out = make([]byte, 0, len(src)+32)
		out = append(out, src[:fieldStart]...)
	}

	for pos < len(src) {
		fieldStart := pos
		tag, tn := readVarint(src[pos:])
		if tn <= 0 {
			return nil, false, nil, &domain.Error{Code: domain.ErrorCodeInvalidProtobuf}
		}
		pos += tn
		fieldNum := tag >> 3
		wireType := tag & 7
		if fieldNum == 0 || fieldNum > maxProtoFieldNum {
			return nil, false, nil, &domain.Error{Code: domain.ErrorCodeInvalidProtobuf}
		}

		// Parse wire framing first so malformed input always returns InvalidProtobuf.
		var valStart, valEnd, lenVarintSize int
		switch wireType {
		case 0: // Varint
			_, vn := readVarint(src[pos:])
			if vn <= 0 {
				return nil, false, nil, &domain.Error{Code: domain.ErrorCodeInvalidProtobuf}
			}
			valStart = pos
			pos += vn
			valEnd = pos
		case 1: // 64-bit
			if len(src)-pos < 8 {
				return nil, false, nil, &domain.Error{Code: domain.ErrorCodeInvalidProtobuf}
			}
			valStart = pos
			pos += 8
			valEnd = pos
		case 2: // Length-delimited
			n, ln := readVarint(src[pos:])
			if ln <= 0 || n > uint64(len(src)-pos-ln) {
				return nil, false, nil, &domain.Error{Code: domain.ErrorCodeInvalidProtobuf}
			}
			lenVarintSize = ln
			pos += ln
			valStart = pos
			pos += int(n)
			valEnd = pos
		case 5: // 32-bit
			if len(src)-pos < 4 {
				return nil, false, nil, &domain.Error{Code: domain.ErrorCodeInvalidProtobuf}
			}
			valStart = pos
			pos += 4
			valEnd = pos
		default: // 3, 4 (groups) and 6, 7 (reserved)
			return nil, false, nil, &domain.Error{Code: domain.ErrorCodeInvalidProtobuf}
		}
		fieldEnd := pos

		fd, known := msg.fields[fieldNum]
		if !known {
			if wireType == 2 {
				return nil, false, nil, &domain.Error{Code: domain.ErrorCodeUnsupportedInput}
			}
			// Unknown scalar (varint, fixed64, fixed32) carries no text; preserve verbatim.
			if out != nil {
				out = append(out, src[fieldStart:fieldEnd]...)
			}
			continue
		}

		val := src[valStart:valEnd]
		switch fd.kind {
		case kindVarint:
			if wireType != 0 {
				return nil, false, nil, &domain.Error{Code: domain.ErrorCodeInvalidProtobuf}
			}
			if out != nil {
				out = append(out, src[fieldStart:fieldEnd]...)
			}
		case kindFixed64:
			if wireType != 1 {
				return nil, false, nil, &domain.Error{Code: domain.ErrorCodeInvalidProtobuf}
			}
			if out != nil {
				out = append(out, src[fieldStart:fieldEnd]...)
			}
		case kindFixed32:
			if wireType != 5 {
				return nil, false, nil, &domain.Error{Code: domain.ErrorCodeInvalidProtobuf}
			}
			if out != nil {
				out = append(out, src[fieldStart:fieldEnd]...)
			}
		case kindPackedFixed64:
			switch wireType {
			case 1:
			case 2:
				if !validatePackedFixed64(val) {
					return nil, false, nil, &domain.Error{Code: domain.ErrorCodeInvalidProtobuf}
				}
			default:
				return nil, false, nil, &domain.Error{Code: domain.ErrorCodeInvalidProtobuf}
			}
			if out != nil {
				out = append(out, src[fieldStart:fieldEnd]...)
			}
		case kindPackedVarint:
			switch wireType {
			case 0:
			case 2:
				if !validatePackedVarints(val) {
					return nil, false, nil, &domain.Error{Code: domain.ErrorCodeInvalidProtobuf}
				}
			default:
				return nil, false, nil, &domain.Error{Code: domain.ErrorCodeInvalidProtobuf}
			}
			if out != nil {
				out = append(out, src[fieldStart:fieldEnd]...)
			}
		case kindOpaqueID:
			if wireType != 2 || (len(val) != 0 && len(val) != fd.opaqueLen) {
				return nil, false, nil, &domain.Error{Code: domain.ErrorCodeInvalidProtobuf}
			}
			if out != nil {
				out = append(out, src[fieldStart:fieldEnd]...)
			}
		case kindForbiddenBytes:
			if wireType != 2 {
				return nil, false, nil, &domain.Error{Code: domain.ErrorCodeInvalidProtobuf}
			}
			if len(val) > 0 {
				return nil, false, nil, &domain.Error{Code: domain.ErrorCodeUnsupportedInput}
			}
			if out != nil {
				out = append(out, src[fieldStart:fieldEnd]...)
			}
		case kindImmutableString:
			if wireType != 2 || !utf8.Valid(val) {
				return nil, false, nil, &domain.Error{Code: domain.ErrorCodeInvalidProtobuf}
			}
			fieldPath := nextProtoPath(path, fd, fieldNum, &counts)
			if rw.visit != nil {
				edits, err := rw.visit(Field{Path: fieldPath, Text: string(val), Immutable: true})
				if err != nil {
					return nil, false, nil, err
				}
				if len(edits) > 0 {
					return nil, false, nil, &domain.Error{Code: domain.ErrorCodeUnsupportedInput}
				}
			}
			if out != nil {
				out = append(out, src[fieldStart:fieldEnd]...)
			}
		case kindString:
			if wireType != 2 || !utf8.Valid(val) {
				return nil, false, nil, &domain.Error{Code: domain.ErrorCodeInvalidProtobuf}
			}
			fieldPath := nextProtoPath(path, fd, fieldNum, &counts)
			var edits []domain.BodyEdit
			if rw.visit != nil {
				var err error
				edits, err = rw.visit(Field{Path: fieldPath, Text: string(val)})
				if err != nil {
					return nil, false, nil, err
				}
			}
			if len(edits) == 0 {
				if out != nil {
					out = append(out, src[fieldStart:fieldEnd]...)
				}
				continue
			}
			newVal, relSpans, err := spliceProtoString(val, base+valStart, edits)
			if err != nil {
				return nil, false, nil, err
			}
			newLenSize := varintLen(uint64(len(newVal)))
			if err := rw.accountDelta(int64(len(newVal)-len(val)) + int64(newLenSize-lenVarintSize)); err != nil {
				return nil, false, nil, err
			}
			copyPrefix(fieldStart)
			out = appendVarint(out, tag)
			out = appendVarint(out, uint64(len(newVal)))
			strOffset := len(out)
			out = append(out, newVal...)
			for i := range relSpans {
				relSpans[i].Result.Start += domain.ByteOffset(strOffset)
				relSpans[i].Result.End += domain.ByteOffset(strOffset)
			}
			spans = append(spans, relSpans...)
		case kindMessage:
			if wireType != 2 {
				return nil, false, nil, &domain.Error{Code: domain.ErrorCodeInvalidProtobuf}
			}
			if depth+1 > maxProtoDepth {
				return nil, false, nil, &domain.Error{Code: domain.ErrorCodeInvalidProtobuf}
			}
			fieldPath := nextProtoPath(path, fd, fieldNum, &counts)
			childOut, childChanged, childSpans, err := rw.message(fd.msg, val, fieldPath, base+valStart, depth+1)
			if err != nil {
				return nil, false, nil, err
			}
			if !childChanged {
				if out != nil {
					out = append(out, src[fieldStart:fieldEnd]...)
				}
				continue
			}
			newLenSize := varintLen(uint64(len(childOut)))
			if delta := int64(newLenSize - lenVarintSize); delta != 0 {
				if err := rw.accountDelta(delta); err != nil {
					return nil, false, nil, err
				}
			}
			copyPrefix(fieldStart)
			out = appendVarint(out, tag)
			out = appendVarint(out, uint64(len(childOut)))
			childOffset := len(out)
			out = append(out, childOut...)
			for i := range childSpans {
				childSpans[i].Result.Start += domain.ByteOffset(childOffset)
				childSpans[i].Result.End += domain.ByteOffset(childOffset)
			}
			spans = append(spans, childSpans...)
		}
	}

	if out == nil {
		return src, false, nil, nil
	}
	return out, true, spans, nil
}

func nextProtoPath(parent string, fd protoField, fieldNum uint64, counts *map[uint64]int) string {
	p := joinPath(parent, fd.name)
	if !fd.repeated {
		return p
	}
	if *counts == nil {
		*counts = make(map[uint64]int)
	}
	idx := (*counts)[fieldNum]
	(*counts)[fieldNum] = idx + 1
	return indexPath(p, idx)
}

// spliceProtoString applies edits to val and returns the rewritten bytes plus
// ProtoSpans in the original order of edits. Source spans are absolute in the
// root payload (offset by rootStart); Result spans are relative to the start
// of the returned slice.
func spliceProtoString(val []byte, rootStart int, edits []domain.BodyEdit) ([]byte, []ProtoSpan, error) {
	order := make([]int, len(edits))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return cmp.Compare(edits[a].Start, edits[b].Start) })

	size, prev := len(val), 0
	for _, i := range order {
		e := edits[i]
		if e.Start < prev || e.End < e.Start || e.End > len(val) {
			return nil, nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
		change := len(e.Replacement) - (e.End - e.Start)
		if change > 0 && size > math.MaxInt-change {
			return nil, nil, &domain.Error{Code: domain.ErrorCodeWorkBudgetExceeded}
		}
		size += change
		prev = e.End
	}

	out := make([]byte, 0, size)
	spans := make([]ProtoSpan, len(edits))
	prev = 0
	for _, i := range order {
		e := edits[i]
		out = append(out, val[prev:e.Start]...)
		resStart := len(out)
		out = append(out, e.Replacement...)
		resEnd := len(out)
		spans[i] = ProtoSpan{
			Source: domain.Span{Start: domain.ByteOffset(rootStart + e.Start), End: domain.ByteOffset(rootStart + e.End)},
			Result: domain.Span{Start: domain.ByteOffset(resStart), End: domain.ByteOffset(resEnd)},
		}
		prev = e.End
	}
	out = append(out, val[prev:]...)
	return out, spans, nil
}

// readVarint decodes an unsigned base-128 protobuf varint (at most 10 bytes).
// Returns (0, -1) on truncation or uint64 overflow.
func readVarint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < len(b) && i < 10; i++ {
		c := b[i]
		if i == 9 && c > 1 {
			return 0, -1
		}
		v |= uint64(c&0x7f) << (7 * i)
		if c < 0x80 {
			return v, i + 1
		}
	}
	return 0, -1
}

func appendVarint(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

func varintLen(v uint64) int {
	n := 1
	for v >= 0x80 {
		v >>= 7
		n++
	}
	return n
}

func validatePackedFixed64(b []byte) bool {
	return len(b)%8 == 0
}

func validatePackedVarints(b []byte) bool {
	for pos := 0; pos < len(b); {
		_, n := readVarint(b[pos:])
		if n <= 0 {
			return false
		}
		pos += n
	}
	return true
}
