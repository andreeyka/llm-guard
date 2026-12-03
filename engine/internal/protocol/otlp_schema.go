package protocol

import "github.com/andreeyka/llm-guard/engine/internal/domain"

type protoFieldKind uint8

const (
	kindString protoFieldKind = iota + 1
	kindImmutableString
	kindMessage
	kindVarint
	kindFixed64
	kindFixed32
	kindPackedFixed64
	kindPackedVarint
	kindOpaqueID
	kindForbiddenBytes
)

type protoField struct {
	name      string
	kind      protoFieldKind
	msg       *protoMessage
	repeated  bool
	opaqueLen int
}

type protoMessage struct {
	fields map[uint64]protoField
}

// OTLP v1 message descriptors (opentelemetry-proto v1.x).
// Field names use protojson camelCase so canonical scope.paths match OTLP JSON.
var (
	protoKeyValue             = &protoMessage{}
	protoAnyValue             = &protoMessage{}
	protoArrayValue           = &protoMessage{}
	protoKeyValueList         = &protoMessage{}
	protoInstrumentationScope = &protoMessage{}
	protoEntityRef            = &protoMessage{}
	protoResource             = &protoMessage{}

	protoExportLogsServiceRequest = &protoMessage{}
	protoResourceLogs             = &protoMessage{}
	protoScopeLogs                = &protoMessage{}
	protoLogRecord                = &protoMessage{}

	protoExportTraceServiceRequest = &protoMessage{}
	protoResourceSpans             = &protoMessage{}
	protoScopeSpans                = &protoMessage{}
	protoSpan                      = &protoMessage{}
	protoSpanEvent                 = &protoMessage{}
	protoSpanLink                  = &protoMessage{}
	protoStatus                    = &protoMessage{}

	protoExportMetricsServiceRequest   = &protoMessage{}
	protoResourceMetrics               = &protoMessage{}
	protoScopeMetrics                  = &protoMessage{}
	protoMetric                        = &protoMessage{}
	protoGauge                         = &protoMessage{}
	protoSum                           = &protoMessage{}
	protoHistogram                     = &protoMessage{}
	protoExponentialHistogram          = &protoMessage{}
	protoSummary                       = &protoMessage{}
	protoNumberDataPoint               = &protoMessage{}
	protoHistogramDataPoint            = &protoMessage{}
	protoExponentialHistogramDataPoint = &protoMessage{}
	protoExpBuckets                    = &protoMessage{}
	protoSummaryDataPoint              = &protoMessage{}
	protoValueAtQuantile               = &protoMessage{}
	protoExemplar                      = &protoMessage{}
)

func init() {
	// common/v1/common.proto
	protoKeyValue.fields = map[uint64]protoField{
		1: {name: "key", kind: kindImmutableString},
		2: {name: "value", kind: kindMessage, msg: protoAnyValue},
		3: {name: "keyStrindex", kind: kindVarint},
	}
	protoAnyValue.fields = map[uint64]protoField{
		1: {name: "stringValue", kind: kindString},
		2: {name: "boolValue", kind: kindVarint},
		3: {name: "intValue", kind: kindVarint},
		4: {name: "doubleValue", kind: kindFixed64},
		5: {name: "arrayValue", kind: kindMessage, msg: protoArrayValue},
		6: {name: "kvlistValue", kind: kindMessage, msg: protoKeyValueList},
		7: {name: "bytesValue", kind: kindForbiddenBytes},
		8: {name: "stringValueStrindex", kind: kindVarint},
	}
	protoArrayValue.fields = map[uint64]protoField{
		1: {name: "values", kind: kindMessage, msg: protoAnyValue, repeated: true},
	}
	protoKeyValueList.fields = map[uint64]protoField{
		1: {name: "values", kind: kindMessage, msg: protoKeyValue, repeated: true},
	}
	protoInstrumentationScope.fields = map[uint64]protoField{
		1: {name: "name", kind: kindString},
		2: {name: "version", kind: kindString},
		3: {name: "attributes", kind: kindMessage, msg: protoKeyValue, repeated: true},
		4: {name: "droppedAttributesCount", kind: kindVarint},
	}
	protoEntityRef.fields = map[uint64]protoField{
		1: {name: "schemaUrl", kind: kindImmutableString},
		2: {name: "type", kind: kindImmutableString},
		3: {name: "idKeys", kind: kindImmutableString, repeated: true},
		4: {name: "descriptionKeys", kind: kindImmutableString, repeated: true},
	}

	// resource/v1/resource.proto
	protoResource.fields = map[uint64]protoField{
		1: {name: "attributes", kind: kindMessage, msg: protoKeyValue, repeated: true},
		2: {name: "droppedAttributesCount", kind: kindVarint},
		3: {name: "entityRefs", kind: kindMessage, msg: protoEntityRef, repeated: true},
	}

	// logs/v1/logs.proto & collector/logs/v1/logs_service.proto
	protoExportLogsServiceRequest.fields = map[uint64]protoField{
		1: {name: "resourceLogs", kind: kindMessage, msg: protoResourceLogs, repeated: true},
	}
	protoResourceLogs.fields = map[uint64]protoField{
		1: {name: "resource", kind: kindMessage, msg: protoResource},
		2: {name: "scopeLogs", kind: kindMessage, msg: protoScopeLogs, repeated: true},
		3: {name: "schemaUrl", kind: kindImmutableString},
	}
	protoScopeLogs.fields = map[uint64]protoField{
		1: {name: "scope", kind: kindMessage, msg: protoInstrumentationScope},
		2: {name: "logRecords", kind: kindMessage, msg: protoLogRecord, repeated: true},
		3: {name: "schemaUrl", kind: kindImmutableString},
	}
	protoLogRecord.fields = map[uint64]protoField{
		1:  {name: "timeUnixNano", kind: kindFixed64},
		2:  {name: "severityNumber", kind: kindVarint},
		3:  {name: "severityText", kind: kindString},
		5:  {name: "body", kind: kindMessage, msg: protoAnyValue},
		6:  {name: "attributes", kind: kindMessage, msg: protoKeyValue, repeated: true},
		7:  {name: "droppedAttributesCount", kind: kindVarint},
		8:  {name: "flags", kind: kindFixed32},
		9:  {name: "traceId", kind: kindOpaqueID, opaqueLen: 16},
		10: {name: "spanId", kind: kindOpaqueID, opaqueLen: 8},
		11: {name: "observedTimeUnixNano", kind: kindFixed64},
		12: {name: "eventName", kind: kindString},
	}

	// trace/v1/trace.proto & collector/trace/v1/trace_service.proto
	protoExportTraceServiceRequest.fields = map[uint64]protoField{
		1: {name: "resourceSpans", kind: kindMessage, msg: protoResourceSpans, repeated: true},
	}
	protoResourceSpans.fields = map[uint64]protoField{
		1: {name: "resource", kind: kindMessage, msg: protoResource},
		2: {name: "scopeSpans", kind: kindMessage, msg: protoScopeSpans, repeated: true},
		3: {name: "schemaUrl", kind: kindImmutableString},
	}
	protoScopeSpans.fields = map[uint64]protoField{
		1: {name: "scope", kind: kindMessage, msg: protoInstrumentationScope},
		2: {name: "spans", kind: kindMessage, msg: protoSpan, repeated: true},
		3: {name: "schemaUrl", kind: kindImmutableString},
	}
	protoSpan.fields = map[uint64]protoField{
		1:  {name: "traceId", kind: kindOpaqueID, opaqueLen: 16},
		2:  {name: "spanId", kind: kindOpaqueID, opaqueLen: 8},
		3:  {name: "traceState", kind: kindString},
		4:  {name: "parentSpanId", kind: kindOpaqueID, opaqueLen: 8},
		5:  {name: "name", kind: kindString},
		6:  {name: "kind", kind: kindVarint},
		7:  {name: "startTimeUnixNano", kind: kindFixed64},
		8:  {name: "endTimeUnixNano", kind: kindFixed64},
		9:  {name: "attributes", kind: kindMessage, msg: protoKeyValue, repeated: true},
		10: {name: "droppedAttributesCount", kind: kindVarint},
		11: {name: "events", kind: kindMessage, msg: protoSpanEvent, repeated: true},
		12: {name: "droppedEventsCount", kind: kindVarint},
		13: {name: "links", kind: kindMessage, msg: protoSpanLink, repeated: true},
		14: {name: "droppedLinksCount", kind: kindVarint},
		15: {name: "status", kind: kindMessage, msg: protoStatus},
		16: {name: "flags", kind: kindFixed32},
		17: {name: "type", kind: kindString},
	}
	protoSpanEvent.fields = map[uint64]protoField{
		1: {name: "timeUnixNano", kind: kindFixed64},
		2: {name: "name", kind: kindString},
		3: {name: "attributes", kind: kindMessage, msg: protoKeyValue, repeated: true},
		4: {name: "droppedAttributesCount", kind: kindVarint},
	}
	protoSpanLink.fields = map[uint64]protoField{
		1: {name: "traceId", kind: kindOpaqueID, opaqueLen: 16},
		2: {name: "spanId", kind: kindOpaqueID, opaqueLen: 8},
		3: {name: "traceState", kind: kindString},
		4: {name: "attributes", kind: kindMessage, msg: protoKeyValue, repeated: true},
		5: {name: "droppedAttributesCount", kind: kindVarint},
		6: {name: "flags", kind: kindFixed32},
	}
	protoStatus.fields = map[uint64]protoField{
		2: {name: "message", kind: kindString},
		3: {name: "code", kind: kindVarint},
	}

	// metrics/v1/metrics.proto & collector/metrics/v1/metrics_service.proto
	protoExportMetricsServiceRequest.fields = map[uint64]protoField{
		1: {name: "resourceMetrics", kind: kindMessage, msg: protoResourceMetrics, repeated: true},
	}
	protoResourceMetrics.fields = map[uint64]protoField{
		1: {name: "resource", kind: kindMessage, msg: protoResource},
		2: {name: "scopeMetrics", kind: kindMessage, msg: protoScopeMetrics, repeated: true},
		3: {name: "schemaUrl", kind: kindImmutableString},
	}
	protoScopeMetrics.fields = map[uint64]protoField{
		1: {name: "scope", kind: kindMessage, msg: protoInstrumentationScope},
		2: {name: "metrics", kind: kindMessage, msg: protoMetric, repeated: true},
		3: {name: "schemaUrl", kind: kindImmutableString},
	}
	protoMetric.fields = map[uint64]protoField{
		1:  {name: "name", kind: kindString},
		2:  {name: "description", kind: kindString},
		3:  {name: "unit", kind: kindString},
		5:  {name: "gauge", kind: kindMessage, msg: protoGauge},
		7:  {name: "sum", kind: kindMessage, msg: protoSum},
		9:  {name: "histogram", kind: kindMessage, msg: protoHistogram},
		10: {name: "exponentialHistogram", kind: kindMessage, msg: protoExponentialHistogram},
		11: {name: "summary", kind: kindMessage, msg: protoSummary},
		12: {name: "metadata", kind: kindMessage, msg: protoKeyValue, repeated: true},
	}
	protoGauge.fields = map[uint64]protoField{
		1: {name: "dataPoints", kind: kindMessage, msg: protoNumberDataPoint, repeated: true},
	}
	protoSum.fields = map[uint64]protoField{
		1: {name: "dataPoints", kind: kindMessage, msg: protoNumberDataPoint, repeated: true},
		2: {name: "aggregationTemporality", kind: kindVarint},
		3: {name: "isMonotonic", kind: kindVarint},
	}
	protoHistogram.fields = map[uint64]protoField{
		1: {name: "dataPoints", kind: kindMessage, msg: protoHistogramDataPoint, repeated: true},
		2: {name: "aggregationTemporality", kind: kindVarint},
	}
	protoExponentialHistogram.fields = map[uint64]protoField{
		1: {name: "dataPoints", kind: kindMessage, msg: protoExponentialHistogramDataPoint, repeated: true},
		2: {name: "aggregationTemporality", kind: kindVarint},
	}
	protoSummary.fields = map[uint64]protoField{
		1: {name: "dataPoints", kind: kindMessage, msg: protoSummaryDataPoint, repeated: true},
	}
	protoNumberDataPoint.fields = map[uint64]protoField{
		2: {name: "startTimeUnixNano", kind: kindFixed64},
		3: {name: "timeUnixNano", kind: kindFixed64},
		4: {name: "asDouble", kind: kindFixed64},
		5: {name: "exemplars", kind: kindMessage, msg: protoExemplar, repeated: true},
		6: {name: "asInt", kind: kindFixed64},
		7: {name: "attributes", kind: kindMessage, msg: protoKeyValue, repeated: true},
		8: {name: "flags", kind: kindVarint},
	}
	protoHistogramDataPoint.fields = map[uint64]protoField{
		2:  {name: "startTimeUnixNano", kind: kindFixed64},
		3:  {name: "timeUnixNano", kind: kindFixed64},
		4:  {name: "count", kind: kindFixed64},
		5:  {name: "sum", kind: kindFixed64},
		6:  {name: "bucketCounts", kind: kindPackedFixed64, repeated: true},
		7:  {name: "explicitBounds", kind: kindPackedFixed64, repeated: true},
		8:  {name: "exemplars", kind: kindMessage, msg: protoExemplar, repeated: true},
		9:  {name: "attributes", kind: kindMessage, msg: protoKeyValue, repeated: true},
		10: {name: "flags", kind: kindVarint},
		11: {name: "min", kind: kindFixed64},
		12: {name: "max", kind: kindFixed64},
	}
	protoExponentialHistogramDataPoint.fields = map[uint64]protoField{
		1:  {name: "attributes", kind: kindMessage, msg: protoKeyValue, repeated: true},
		2:  {name: "startTimeUnixNano", kind: kindFixed64},
		3:  {name: "timeUnixNano", kind: kindFixed64},
		4:  {name: "count", kind: kindFixed64},
		5:  {name: "sum", kind: kindFixed64},
		6:  {name: "scale", kind: kindVarint},
		7:  {name: "zeroCount", kind: kindFixed64},
		8:  {name: "positive", kind: kindMessage, msg: protoExpBuckets},
		9:  {name: "negative", kind: kindMessage, msg: protoExpBuckets},
		10: {name: "flags", kind: kindVarint},
		11: {name: "exemplars", kind: kindMessage, msg: protoExemplar, repeated: true},
		12: {name: "min", kind: kindFixed64},
		13: {name: "max", kind: kindFixed64},
		14: {name: "zeroThreshold", kind: kindFixed64},
	}
	protoExpBuckets.fields = map[uint64]protoField{
		1: {name: "offset", kind: kindVarint},
		2: {name: "bucketCounts", kind: kindPackedVarint, repeated: true},
	}
	protoSummaryDataPoint.fields = map[uint64]protoField{
		2: {name: "startTimeUnixNano", kind: kindFixed64},
		3: {name: "timeUnixNano", kind: kindFixed64},
		4: {name: "count", kind: kindFixed64},
		5: {name: "sum", kind: kindFixed64},
		6: {name: "quantileValues", kind: kindMessage, msg: protoValueAtQuantile, repeated: true},
		7: {name: "attributes", kind: kindMessage, msg: protoKeyValue, repeated: true},
		8: {name: "flags", kind: kindVarint},
	}
	protoValueAtQuantile.fields = map[uint64]protoField{
		1: {name: "quantile", kind: kindFixed64},
		2: {name: "value", kind: kindFixed64},
	}
	protoExemplar.fields = map[uint64]protoField{
		2: {name: "timeUnixNano", kind: kindFixed64},
		3: {name: "asDouble", kind: kindFixed64},
		4: {name: "spanId", kind: kindOpaqueID, opaqueLen: 8},
		5: {name: "traceId", kind: kindOpaqueID, opaqueLen: 16},
		6: {name: "asInt", kind: kindFixed64},
		7: {name: "filteredAttributes", kind: kindMessage, msg: protoKeyValue, repeated: true},
	}
}

func otlpRootMessage(format domain.WireFormat) *protoMessage {
	switch format {
	case domain.WireFormatOTLPLogs:
		return protoExportLogsServiceRequest
	case domain.WireFormatOTLPMetrics:
		return protoExportMetricsServiceRequest
	case domain.WireFormatOTLPTraces:
		return protoExportTraceServiceRequest
	default:
		return nil
	}
}
