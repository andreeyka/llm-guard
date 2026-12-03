package guard

import (
	"encoding/binary"
	"errors"
	"math"
	"mime"
	"net/http"
	"strings"

	"github.com/andreeyka/llm-guard/engine"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
)

func protoMedia(h http.Header) bool {
	typ, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	return err == nil && typ == "application/x-protobuf"
}

func grpcMedia(h http.Header) bool {
	typ, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	return err == nil && (typ == "application/grpc" || typ == "application/grpc+proto")
}

func isOTLPFormat(f engine.Format) bool {
	return f == engine.OTLPLogs || f == engine.OTLPMetrics || f == engine.OTLPTraces
}

// unwrapUnaryGRPC validates and extracts the single protobuf message from a
// unary gRPC request body (5-byte Length-Prefixed-Message header + optional
// Grpc-Encoding compression). Multi-frame / streaming bodies are refused.
func unwrapUnaryGRPC(body []byte, h http.Header, limit int64) (payload []byte, compressed bool, enc string, reason string) {
	if len(body) < 5 {
		return nil, false, "", "invalid_encoding"
	}
	flag := body[0]
	if flag != 0 && flag != 1 {
		return nil, false, "", "invalid_encoding"
	}
	frameLen := binary.BigEndian.Uint32(body[1:5])
	want := 5 + int64(frameLen)
	if int64(len(body)) > want {
		return nil, false, "", "unsupported_media_type"
	}
	if int64(len(body)) < want {
		return nil, false, "", "invalid_encoding"
	}
	frame := body[5:]
	if flag == 0 {
		if int64(len(frame)) > limit {
			return nil, false, "", "body_limit"
		}
		return frame, false, "", ""
	}
	// Compressed flag is set: require a single unambiguous Grpc-Encoding.
	values := h.Values("Grpc-Encoding")
	if len(values) != 1 {
		return nil, false, "", "invalid_encoding"
	}
	enc = strings.ToLower(strings.TrimSpace(values[0]))
	switch enc {
	case "", "identity":
		return nil, false, "", "invalid_encoding"
	case "gzip", "deflate":
		decoded, err := decode(frame, []string{enc}, limit)
		if err != nil {
			if errors.Is(err, errBodyLimit) {
				return nil, false, "", "body_limit"
			}
			return nil, false, "", "invalid_encoding"
		}
		return decoded, true, enc, ""
	default:
		return nil, false, "", "unsupported_encoding"
	}
}

// wrapUnaryGRPC encodes a single protobuf payload back into a 5-byte unary
// gRPC frame, preserving the request's compression flag and Grpc-Encoding.
func wrapUnaryGRPC(payload []byte, compressed bool, enc string) ([]byte, error) {
	out := payload
	if compressed {
		var err error
		out, err = encodeLayer(payload, enc)
		if err != nil {
			return nil, err
		}
	}
	if uint64(len(out)) > math.MaxUint32 {
		return nil, errBodyLimit
	}
	frame := make([]byte, 5+len(out))
	if compressed {
		frame[0] = 1
	}
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(out)))
	copy(frame[5:], out)
	return frame, nil
}

// grpcRefusal builds a gRPC-compliant refusal response carrying Grpc-Status
// and Grpc-Message in HTTP trailers.
func grpcRefusal(reason string) *proxy.Response {
	status := "3" // INVALID_ARGUMENT
	switch reason {
	case engine.CodeProviderCredential, reasonFileOperation, reasonUnregistered, reasonTelemetryBlocked:
		status = "7" // PERMISSION_DENIED
	case "body_limit":
		status = "8" // RESOURCE_EXHAUSTED
	case "encoding_failed", engine.CodeUnavailable:
		status = "13" // INTERNAL
	}
	return &proxy.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/grpc"}},
		Trailer: http.Header{
			"Grpc-Status":  {status},
			"Grpc-Message": {reason},
		},
	}
}
