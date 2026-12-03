package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// Protobuf test builders (zero-dep wire encoding helpers).
func pbVarint(fieldNum, val uint64) []byte {
	out := appendVarint(nil, (fieldNum<<3)|0)
	return appendVarint(out, val)
}

func pbFixed64(fieldNum, val uint64) []byte {
	out := appendVarint(nil, (fieldNum<<3)|1)
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], val)
	return append(out, buf[:]...)
}

func pbDouble(fieldNum uint64, val float64) []byte {
	return pbFixed64(fieldNum, math.Float64bits(val))
}

func pbFixed32(fieldNum uint64, val uint32) []byte {
	out := appendVarint(nil, (fieldNum<<3)|5)
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], val)
	return append(out, buf[:]...)
}

func pbBytes(fieldNum uint64, payload []byte) []byte {
	out := appendVarint(nil, (fieldNum<<3)|2)
	out = appendVarint(out, uint64(len(payload)))
	return append(out, payload...)
}

func pbString(fieldNum uint64, s string) []byte {
	return pbBytes(fieldNum, []byte(s))
}

func pbConcat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func pbKVString(k, v string) []byte {
	return pbConcat(pbString(1, k), pbBytes(2, pbString(1, v)))
}

func pbReplaceSecret(secret, repl string) FieldVisitor {
	return func(f Field) ([]domain.BodyEdit, error) {
		var edits []domain.BodyEdit
		for off := 0; off < len(f.Text); {
			i := strings.Index(f.Text[off:], secret)
			if i < 0 {
				break
			}
			start := off + i
			end := start + len(secret)
			edits = append(edits, domain.BodyEdit{Start: start, End: end, Replacement: repl})
			off = end
		}
		return edits, nil
	}
}

func assertProtoErrorCode(t *testing.T, err error, want domain.ErrorCode) {
	t.Helper()
	var de *domain.Error
	if !errors.As(err, &de) || de.Code != want {
		t.Fatalf("got error %v, want domain.ErrorCode %q", err, want)
	}
}

func collectVisited(t *testing.T, wf domain.WireFormat, raw []byte) map[string]string {
	t.Helper()
	got := map[string]string{}
	if err := VisitOTLPProtobuf(wf, raw, func(f Field) error {
		got[f.Path] = f.Text
		return nil
	}); err != nil {
		t.Fatalf("VisitOTLPProtobuf failed: %v", err)
	}
	return got
}

func TestOTLPProtobufLogsRoundTrip(t *testing.T) {
	traceID := bytes.Repeat([]byte{0xab}, 16)
	spanID := bytes.Repeat([]byte{0xcd}, 8)

	// Nested ArrayValue and KeyValueList inside attributes + Resource.EntityRef
	nestedArray := pbBytes(5, pbConcat(
		pbBytes(1, pbString(1, "arr secret ada@lab.test")),
		pbBytes(1, pbVarint(3, 42)),
	))
	nestedKVList := pbBytes(6, pbBytes(1, pbKVString("nested.key", "kv secret ada@lab.test")))
	entityRef := pbConcat(
		pbString(1, "https://opentelemetry.io/schemas/1.26.0"),
		pbString(2, "service"),
		pbString(3, "service.name"),
		pbString(4, "service.version"),
	)
	resource := pbConcat(
		pbBytes(1, pbKVString("user.email", "ada@lab.test")),
		pbVarint(2, 1),
		pbBytes(3, entityRef),
	)
	scope := pbConcat(
		pbString(1, "codex-ada@lab.test"),
		pbString(2, "1.0.0"),
		pbBytes(3, pbKVString("scope.attr", "hello ada@lab.test")),
		pbVarint(4, 0),
	)
	logRec := pbConcat(
		pbFixed64(1, 1700000000000000000),
		pbVarint(2, 9),
		pbString(3, "INFO ada@lab.test"),
		pbBytes(5, pbString(1, "prompt for ada@lab.test")),
		pbBytes(6, pbConcat(pbString(1, "arr"), pbBytes(2, nestedArray))),
		pbBytes(6, pbConcat(pbString(1, "kvl"), pbBytes(2, nestedKVList))),
		pbVarint(7, 2),
		pbFixed32(8, 1),
		pbBytes(9, traceID),
		pbBytes(10, spanID),
		pbFixed64(11, 1700000000000000100),
		pbString(12, "event.ada@lab.test"),
	)
	scopeLogs := pbConcat(
		pbBytes(1, scope),
		pbBytes(2, logRec),
		pbString(3, "https://schema.test/scope"),
	)
	resLogs := pbConcat(
		pbBytes(1, resource),
		pbBytes(2, scopeLogs),
		pbString(3, "https://schema.test/resource"),
	)
	payload := pbBytes(1, resLogs)

	const secret = "ada@lab.test"
	const repl = "[EMAIL:1234567890abcdef]"

	res, err := RedactOTLPProtobuf(domain.WireFormatOTLPLogs, payload, nil, pbReplaceSecret(secret, repl))
	if err != nil {
		t.Fatalf("RedactOTLPProtobuf: %v", err)
	}
	if !res.Changed {
		t.Fatal("expected Changed=true")
	}
	if bytes.Contains(res.Body, []byte(secret)) {
		t.Fatalf("secret leaked in rewritten protobuf")
	}
	if !bytes.Contains(res.Body, traceID) || !bytes.Contains(res.Body, spanID) {
		t.Fatal("binary trace_id / span_id were corrupted")
	}

	// Verify exact Source and Result spans for every occurrence.
	if len(res.Spans) != 8 {
		t.Fatalf("got %d spans, want 8", len(res.Spans))
	}
	for i, sp := range res.Spans {
		srcSlice := payload[sp.Source.Start:sp.Source.End]
		dstSlice := res.Body[sp.Result.Start:sp.Result.End]
		if string(srcSlice) != secret {
			t.Errorf("span %d source=%q, want %q", i, srcSlice, secret)
		}
		if string(dstSlice) != repl {
			t.Errorf("span %d result=%q, want %q", i, dstSlice, repl)
		}
	}

	// Re-parse rewritten protobuf and check canonical protojson paths.
	visited := collectVisited(t, domain.WireFormatOTLPLogs, res.Body)
	for path, want := range map[string]string{
		"/resourceLogs/0/resource/attributes/0/key":                                                          "user.email",
		"/resourceLogs/0/resource/attributes/0/value/stringValue":                                            repl,
		"/resourceLogs/0/resource/entityRefs/0/idKeys/0":                                                     "service.name",
		"/resourceLogs/0/scopeLogs/0/scope/name":                                                             "codex-" + repl,
		"/resourceLogs/0/scopeLogs/0/scope/attributes/0/value/stringValue":                                   "hello " + repl,
		"/resourceLogs/0/scopeLogs/0/logRecords/0/severityText":                                              "INFO " + repl,
		"/resourceLogs/0/scopeLogs/0/logRecords/0/body/stringValue":                                          "prompt for " + repl,
		"/resourceLogs/0/scopeLogs/0/logRecords/0/attributes/0/value/arrayValue/values/0/stringValue":        "arr secret " + repl,
		"/resourceLogs/0/scopeLogs/0/logRecords/0/attributes/1/value/kvlistValue/values/0/value/stringValue": "kv secret " + repl,
		"/resourceLogs/0/scopeLogs/0/logRecords/0/eventName":                                                 "event." + repl,
	} {
		if got := visited[path]; got != want {
			t.Errorf("path %s = %q, want %q", path, got, want)
		}
	}
}

func TestOTLPProtobufMetricsAllTypesAndPacked(t *testing.T) {
	traceID := bytes.Repeat([]byte{0x11}, 16)
	spanID := bytes.Repeat([]byte{0x22}, 8)

	// Exemplar uses field 7 for filtered_attributes!
	exemplar := pbConcat(
		pbFixed64(2, 1000),
		pbDouble(3, 3.14),
		pbBytes(4, spanID),
		pbBytes(5, traceID),
		pbBytes(7, pbKVString("ex.user", "ada@lab.test")),
	)
	// NumberDataPoint uses field 5 for exemplars, field 7 for attributes!
	numDP := pbConcat(
		pbFixed64(2, 100),
		pbFixed64(3, 200),
		pbDouble(4, 12.5),
		pbBytes(5, exemplar),
		pbBytes(7, pbKVString("dp.user", "ada@lab.test")),
		pbVarint(8, 1),
	)
	// HistogramDataPoint with packed fixed64 bucket_counts (field 6) & explicit_bounds (field 7)
	var packedCounts, packedBounds []byte
	for _, c := range []uint64{1, 2, 3} {
		var buf [8]byte
		binary.LittleEndian.PutUint64(buf[:], c)
		packedCounts = append(packedCounts, buf[:]...)
	}
	for _, b := range []float64{0.5, 1.0} {
		var buf [8]byte
		binary.LittleEndian.PutUint64(buf[:], math.Float64bits(b))
		packedBounds = append(packedBounds, buf[:]...)
	}
	histDP := pbConcat(
		pbFixed64(4, 6),
		pbDouble(5, 4.5),
		pbBytes(6, packedCounts),
		pbBytes(7, packedBounds),
		pbBytes(8, exemplar),
		pbBytes(9, pbKVString("hist.user", "ada@lab.test")),
		pbVarint(10, 0),
		pbDouble(11, 0.1),
		pbDouble(12, 2.0),
	)
	// ExponentialHistogramDataPoint with packed varint bucket_counts (ExpBuckets field 2)
	var packedVarints []byte
	for _, c := range []uint64{0, 128, 16384} {
		packedVarints = appendVarint(packedVarints, c)
	}
	expBuckets := pbConcat(pbVarint(1, 0), pbBytes(2, packedVarints))
	expDP := pbConcat(
		pbBytes(1, pbKVString("exp.user", "ada@lab.test")),
		pbFixed64(4, 16512),
		pbVarint(6, 2),
		pbFixed64(7, 1),
		pbBytes(8, expBuckets),
		pbBytes(9, expBuckets),
		pbVarint(10, 0),
		pbBytes(11, exemplar),
		pbDouble(14, 0.01),
	)
	// SummaryDataPoint
	sumDP := pbConcat(
		pbFixed64(4, 10),
		pbDouble(5, 50.0),
		pbBytes(6, pbConcat(pbDouble(1, 0.99), pbDouble(2, 9.5))),
		pbBytes(7, pbKVString("sum.user", "ada@lab.test")),
		pbVarint(8, 0),
	)

	mGauge := pbConcat(pbString(1, "m.gauge"), pbString(2, "desc ada@lab.test"), pbString(3, "ms"), pbBytes(5, pbBytes(1, numDP)), pbBytes(12, pbKVString("meta", "ada@lab.test")))
	mSum := pbConcat(pbString(1, "m.sum"), pbBytes(7, pbConcat(pbBytes(1, numDP), pbVarint(2, 2), pbVarint(3, 1))))
	mHist := pbConcat(pbString(1, "m.hist"), pbBytes(9, pbConcat(pbBytes(1, histDP), pbVarint(2, 1))))
	mExp := pbConcat(pbString(1, "m.exp"), pbBytes(10, pbConcat(pbBytes(1, expDP), pbVarint(2, 2))))
	mSummary := pbConcat(pbString(1, "m.summary"), pbBytes(11, pbBytes(1, sumDP)))

	scopeMetrics := pbConcat(
		pbBytes(2, mGauge),
		pbBytes(2, mSum),
		pbBytes(2, mHist),
		pbBytes(2, mExp),
		pbBytes(2, mSummary),
	)
	payload := pbBytes(1, pbBytes(2, scopeMetrics))

	res, err := RedactOTLPProtobuf(domain.WireFormatOTLPMetrics, payload, nil, pbReplaceSecret("ada@lab.test", "[REDACTED]"))
	if err != nil {
		t.Fatalf("RedactOTLPProtobuf metrics: %v", err)
	}
	if !res.Changed || bytes.Contains(res.Body, []byte("ada@lab.test")) {
		t.Fatalf("expected all metrics secrets replaced, changed=%v", res.Changed)
	}
	visited := collectVisited(t, domain.WireFormatOTLPMetrics, res.Body)
	for _, p := range []string{
		"/resourceMetrics/0/scopeMetrics/0/metrics/0/description",
		"/resourceMetrics/0/scopeMetrics/0/metrics/0/metadata/0/value/stringValue",
		"/resourceMetrics/0/scopeMetrics/0/metrics/0/gauge/dataPoints/0/exemplars/0/filteredAttributes/0/value/stringValue",
		"/resourceMetrics/0/scopeMetrics/0/metrics/0/gauge/dataPoints/0/attributes/0/value/stringValue",
		"/resourceMetrics/0/scopeMetrics/0/metrics/1/sum/dataPoints/0/attributes/0/value/stringValue",
		"/resourceMetrics/0/scopeMetrics/0/metrics/2/histogram/dataPoints/0/attributes/0/value/stringValue",
		"/resourceMetrics/0/scopeMetrics/0/metrics/3/exponentialHistogram/dataPoints/0/attributes/0/value/stringValue",
		"/resourceMetrics/0/scopeMetrics/0/metrics/4/summary/dataPoints/0/attributes/0/value/stringValue",
	} {
		if !strings.Contains(visited[p], "[REDACTED]") {
			t.Errorf("path %s = %q, expected [REDACTED]", p, visited[p])
		}
	}
}

func TestOTLPProtobufTracesRoundTrip(t *testing.T) {
	traceID := bytes.Repeat([]byte{0x33}, 16)
	spanID := bytes.Repeat([]byte{0x44}, 8)
	parentID := bytes.Repeat([]byte{0x55}, 8)

	event := pbConcat(
		pbFixed64(1, 500),
		pbString(2, "evt ada@lab.test"),
		pbBytes(3, pbKVString("e.k", "ada@lab.test")),
		pbVarint(4, 0),
	)
	link := pbConcat(
		pbBytes(1, traceID),
		pbBytes(2, spanID),
		pbString(3, "ts=ada@lab.test"),
		pbBytes(4, pbKVString("l.k", "ada@lab.test")),
		pbVarint(5, 0),
		pbFixed32(6, 1),
	)
	status := pbConcat(pbString(2, "err ada@lab.test"), pbVarint(3, 2))
	span := pbConcat(
		pbBytes(1, traceID),
		pbBytes(2, spanID),
		pbString(3, "state=ada@lab.test"),
		pbBytes(4, parentID),
		pbString(5, "span ada@lab.test"),
		pbVarint(6, 2),
		pbFixed64(7, 100),
		pbFixed64(8, 200),
		pbBytes(9, pbKVString("s.k", "ada@lab.test")),
		pbBytes(11, event),
		pbBytes(13, link),
		pbBytes(15, status),
		pbFixed32(16, 1),
		pbString(17, "type-ada@lab.test"),
	)
	payload := pbBytes(1, pbBytes(2, pbBytes(2, span)))

	res, err := RedactOTLPProtobuf(domain.WireFormatOTLPTraces, payload, nil, pbReplaceSecret("ada@lab.test", "[MASK]"))
	if err != nil {
		t.Fatalf("RedactOTLPProtobuf traces: %v", err)
	}
	if !res.Changed || bytes.Contains(res.Body, []byte("ada@lab.test")) {
		t.Fatal("traces secret not replaced")
	}
	visited := collectVisited(t, domain.WireFormatOTLPTraces, res.Body)
	for path, want := range map[string]string{
		"/resourceSpans/0/scopeSpans/0/spans/0/traceState":                     "state=[MASK]",
		"/resourceSpans/0/scopeSpans/0/spans/0/name":                           "span [MASK]",
		"/resourceSpans/0/scopeSpans/0/spans/0/attributes/0/value/stringValue": "[MASK]",
		"/resourceSpans/0/scopeSpans/0/spans/0/events/0/name":                  "evt [MASK]",
		"/resourceSpans/0/scopeSpans/0/spans/0/links/0/traceState":             "ts=[MASK]",
		"/resourceSpans/0/scopeSpans/0/spans/0/status/message":                 "err [MASK]",
		"/resourceSpans/0/scopeSpans/0/spans/0/type":                           "type-[MASK]",
	} {
		if visited[path] != want {
			t.Errorf("path %s = %q, want %q", path, visited[path], want)
		}
	}
}

func TestOTLPProtobufVarintBoundariesAndZeroCopy(t *testing.T) {
	// Test crossing 127 -> 128 (1-byte to 2-byte varint) and 16383 -> 16384 (2-byte to 3-byte varint).
	for _, baseLen := range []int{120, 16375} {
		secret := "ada@lab.test"
		text := strings.Repeat("a", baseLen-len(secret)) + secret // len == baseLen
		repl := strings.Repeat("X", len(secret)+30)               // crosses boundary in string AND all ancestors!
		payload := pbBytes(1, pbBytes(2, pbBytes(2, pbBytes(5, pbString(1, text)))))

		res, err := RedactOTLPProtobuf(domain.WireFormatOTLPLogs, payload, nil, pbReplaceSecret(secret, repl))
		if err != nil {
			t.Fatalf("baseLen=%d: %v", baseLen, err)
		}
		if !res.Changed || len(res.Spans) != 1 {
			t.Fatalf("baseLen=%d: changed=%v spans=%d", baseLen, res.Changed, len(res.Spans))
		}
		sp := res.Spans[0]
		if string(payload[sp.Source.Start:sp.Source.End]) != secret {
			t.Fatalf("baseLen=%d: source span mismatch", baseLen)
		}
		if string(res.Body[sp.Result.Start:sp.Result.End]) != repl {
			t.Fatalf("baseLen=%d: result span mismatch", baseLen)
		}
		visited := collectVisited(t, domain.WireFormatOTLPLogs, res.Body)
		want := strings.Repeat("a", baseLen-len(secret)) + repl
		if got := visited["/resourceLogs/0/scopeLogs/0/logRecords/0/body/stringValue"]; got != want {
			t.Fatalf("baseLen=%d: round-trip mismatch (got len %d, want %d)", baseLen, len(got), len(want))
		}
	}

	// Zero-copy fast path when nothing changes.
	clean := pbBytes(1, pbBytes(2, pbBytes(2, pbBytes(5, pbString(1, "clean log")))))
	res, err := RedactOTLPProtobuf(domain.WireFormatOTLPLogs, clean, nil, pbReplaceSecret("ada@lab.test", "[X]"))
	if err != nil {
		t.Fatalf("clean: %v", err)
	}
	if res.Changed || &res.Body[0] != &clean[0] {
		t.Fatalf("expected zero-copy fast path on unchanged payload")
	}
}

func TestOTLPProtobufFailClosed(t *testing.T) {
	t.Run("unknown_len_field_unsupported", func(t *testing.T) {
		raw := pbString(999, "surprise")
		_, err := RedactOTLPProtobuf(domain.WireFormatOTLPLogs, raw, nil, nil)
		assertProtoErrorCode(t, err, domain.ErrorCodeUnsupportedInput)
	})

	t.Run("unknown_scalar_fields_preserved", func(t *testing.T) {
		raw := pbConcat(pbVarint(991, 123), pbFixed64(992, 456), pbFixed32(993, 789))
		res, err := RedactOTLPProtobuf(domain.WireFormatOTLPLogs, raw, nil, nil)
		if err != nil || res.Changed || !bytes.Equal(res.Body, raw) {
			t.Fatalf("unknown scalars: err=%v changed=%v", err, res.Changed)
		}
	})

	t.Run("non_empty_bytes_value_unsupported", func(t *testing.T) {
		raw := pbBytes(1, pbBytes(2, pbBytes(2, pbBytes(5, pbBytes(7, []byte{0x01, 0x02})))))
		_, err := RedactOTLPProtobuf(domain.WireFormatOTLPLogs, raw, nil, nil)
		assertProtoErrorCode(t, err, domain.ErrorCodeUnsupportedInput)
	})

	t.Run("empty_bytes_value_allowed", func(t *testing.T) {
		raw := pbBytes(1, pbBytes(2, pbBytes(2, pbBytes(5, pbBytes(7, nil)))))
		if _, err := RedactOTLPProtobuf(domain.WireFormatOTLPLogs, raw, nil, nil); err != nil {
			t.Fatalf("empty bytes_value rejected: %v", err)
		}
	})

	t.Run("secret_in_immutable_key_unsupported", func(t *testing.T) {
		raw := pbBytes(1, pbBytes(1, pbBytes(1, pbKVString("ada@lab.test", "ok"))))
		_, err := RedactOTLPProtobuf(domain.WireFormatOTLPLogs, raw, nil, pbReplaceSecret("ada@lab.test", "[X]"))
		assertProtoErrorCode(t, err, domain.ErrorCodeUnsupportedInput)
	})

	t.Run("secret_in_schema_url_unsupported", func(t *testing.T) {
		raw := pbBytes(1, pbString(3, "https://ada@lab.test/schema"))
		_, err := RedactOTLPProtobuf(domain.WireFormatOTLPLogs, raw, nil, pbReplaceSecret("ada@lab.test", "[X]"))
		assertProtoErrorCode(t, err, domain.ErrorCodeUnsupportedInput)
	})

	invalidCases := map[string]struct {
		wf  domain.WireFormat
		raw []byte
	}{
		"invalid_utf8_string":        {domain.WireFormatOTLPLogs, pbBytes(1, pbBytes(2, pbBytes(2, pbBytes(5, pbBytes(1, []byte{0xff, 0xfe})))))},
		"invalid_utf8_immutable":     {domain.WireFormatOTLPLogs, pbBytes(1, pbBytes(3, []byte{0xff}))},
		"wire_type_3_sgroup":         {domain.WireFormatOTLPLogs, []byte{(1 << 3) | 3}},
		"wire_type_4_egroup":         {domain.WireFormatOTLPLogs, []byte{(1 << 3) | 4}},
		"wire_type_6_reserved":       {domain.WireFormatOTLPLogs, []byte{(1 << 3) | 6}},
		"wire_type_7_reserved":       {domain.WireFormatOTLPLogs, []byte{(1 << 3) | 7}},
		"field_num_zero":             {domain.WireFormatOTLPLogs, []byte{0x00, 0x01}},
		"bad_trace_id_len":           {domain.WireFormatOTLPLogs, pbBytes(1, pbBytes(2, pbBytes(2, pbBytes(9, []byte{1, 2, 3}))))},
		"bad_span_id_len":            {domain.WireFormatOTLPTraces, pbBytes(1, pbBytes(2, pbBytes(2, pbBytes(2, []byte{1, 2, 3}))))},
		"bad_parent_span_id_len":     {domain.WireFormatOTLPTraces, pbBytes(1, pbBytes(2, pbBytes(2, pbBytes(4, []byte{1, 2, 3, 4, 5}))))},
		"bad_packed_fixed64_len":     {domain.WireFormatOTLPMetrics, pbBytes(1, pbBytes(2, pbBytes(2, pbBytes(9, pbBytes(1, pbBytes(6, []byte{1, 2, 3}))))))},
		"bad_packed_varint_trunc":    {domain.WireFormatOTLPMetrics, pbBytes(1, pbBytes(2, pbBytes(2, pbBytes(10, pbBytes(1, pbBytes(8, pbBytes(2, []byte{0x80})))))))},
		"wrong_wire_type_for_string": {domain.WireFormatOTLPLogs, pbBytes(1, pbBytes(2, pbBytes(2, pbVarint(3, 1))))},
		"truncated_len":              {domain.WireFormatOTLPLogs, []byte{0x0a, 0x10, 0x01, 0x02}},
		"overflow_varint":            {domain.WireFormatOTLPLogs, []byte{0x08, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02}},
	}
	for name, tc := range invalidCases {
		t.Run(name, func(t *testing.T) {
			_, err := RedactOTLPProtobuf(tc.wf, tc.raw, nil, nil)
			assertProtoErrorCode(t, err, domain.ErrorCodeInvalidProtobuf)
		})
	}

	t.Run("depth_exceeds_64", func(t *testing.T) {
		// Nest ArrayValue -> AnyValue recursively beyond maxProtoDepth.
		inner := pbString(1, "deep")
		for i := 0; i < maxProtoDepth+2; i++ {
			inner = pbBytes(5, pbBytes(1, inner))
		}
		raw := pbBytes(1, pbBytes(2, pbBytes(2, pbBytes(5, inner))))
		_, err := RedactOTLPProtobuf(domain.WireFormatOTLPLogs, raw, nil, nil)
		assertProtoErrorCode(t, err, domain.ErrorCodeInvalidProtobuf)
	})
}

func FuzzOTLPProtobuf(f *testing.F) {
	f.Add(uint8(0), pbBytes(1, pbBytes(2, pbBytes(2, pbBytes(5, pbString(1, "hello ada@lab.test"))))))
	f.Add(uint8(1), pbBytes(1, pbBytes(2, pbBytes(2, pbBytes(5, pbBytes(1, pbBytes(7, pbKVString("k", "ada@lab.test"))))))))
	f.Add(uint8(2), pbBytes(1, pbBytes(2, pbBytes(2, pbString(5, "span ada@lab.test")))))
	f.Add(uint8(0), []byte{0x0a, 0x80, 0x80})

	formats := []domain.WireFormat{domain.WireFormatOTLPLogs, domain.WireFormatOTLPMetrics, domain.WireFormatOTLPTraces}
	f.Fuzz(func(t *testing.T, kind uint8, data []byte) {
		wf := formats[int(kind)%len(formats)]
		res, err := RedactOTLPProtobuf(wf, data, nil, pbReplaceSecret("a", "BB"))
		if err != nil {
			return
		}
		// Any accepted and rewritten output must still parse cleanly.
		if err := VisitOTLPProtobuf(wf, res.Body, nil); err != nil {
			t.Fatalf("rewritten output failed re-parse: %v", err)
		}
		for _, sp := range res.Spans {
			if int(sp.Source.Start) < 0 || int(sp.Source.End) > len(data) || sp.Source.Start > sp.Source.End {
				t.Fatalf("invalid source span %+v for len %d", sp.Source, len(data))
			}
			if int(sp.Result.Start) < 0 || int(sp.Result.End) > len(res.Body) || sp.Result.Start > sp.Result.End {
				t.Fatalf("invalid result span %+v for len %d", sp.Result, len(res.Body))
			}
		}
	})
}
