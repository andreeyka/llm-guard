package guard

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/andreeyka/llm-guard/engine"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"llm-guard/internal/config"
)

func guardPBVarint(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

func guardPBBytes(fieldNum uint64, payload []byte) []byte {
	out := guardPBVarint(nil, (fieldNum<<3)|2)
	out = guardPBVarint(out, uint64(len(payload)))
	return append(out, payload...)
}

func guardPBString(fieldNum uint64, s string) []byte {
	return guardPBBytes(fieldNum, []byte(s))
}

func guardPBKV(k, v string) []byte {
	var out []byte
	out = append(out, guardPBString(1, k)...)
	out = append(out, guardPBBytes(2, guardPBString(1, v))...)
	return out
}

func guardOTLPMetricsProto(emailVal string) []byte {
	// ExportMetricsServiceRequest { resource_metrics: [{ resource: { attributes: [{ key: "user.email", value: { string_value: emailVal } }] } }] }
	res := guardPBBytes(1, guardPBKV("user.email", emailVal))
	resMetrics := guardPBBytes(1, res)
	return guardPBBytes(1, resMetrics)
}

func guardOTLPLogsProto(bodyVal string) []byte {
	// ExportLogsServiceRequest { resource_logs: [{ scope_logs: [{ log_records: [{ body: { string_value: bodyVal } }] }] }] }
	logRec := guardPBBytes(5, guardPBString(1, bodyVal))
	scopeLogs := guardPBBytes(2, logRec)
	resLogs := guardPBBytes(2, scopeLogs)
	return guardPBBytes(1, resLogs)
}

func gzipBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestUnaryGRPCFramingUnit(t *testing.T) {
	payload := guardOTLPLogsProto("hello " + canaryEmail)

	// Uncompressed round-trip.
	frame, err := wrapUnaryGRPC(payload, false, "")
	if err != nil {
		t.Fatalf("wrap uncompressed: %v", err)
	}
	got, comp, enc, reason := unwrapUnaryGRPC(frame, http.Header{}, 1<<20)
	if reason != "" || comp || enc != "" || !bytes.Equal(got, payload) {
		t.Fatalf("unwrap uncompressed: reason=%q comp=%v enc=%q equal=%v", reason, comp, enc, bytes.Equal(got, payload))
	}

	// Gzip and deflate round-trips.
	for _, alg := range []string{"gzip", "deflate"} {
		cFrame, err := wrapUnaryGRPC(payload, true, alg)
		if err != nil {
			t.Fatalf("wrap %s: %v", alg, err)
		}
		h := http.Header{"Grpc-Encoding": {alg}}
		got, comp, enc, reason := unwrapUnaryGRPC(cFrame, h, 1<<20)
		if reason != "" || !comp || enc != alg || !bytes.Equal(got, payload) {
			t.Fatalf("unwrap %s: reason=%q comp=%v enc=%q equal=%v", alg, reason, comp, enc, bytes.Equal(got, payload))
		}
	}

	// Multi-frame gRPC rejected as unsupported_media_type.
	multi := append(append([]byte(nil), frame...), frame...)
	if _, _, _, r := unwrapUnaryGRPC(multi, http.Header{}, 1<<20); r != "unsupported_media_type" {
		t.Fatalf("multi-frame reason=%q, want unsupported_media_type", r)
	}

	// Short / truncated / invalid flag / missing encoding / unknown encoding / limit.
	if _, _, _, r := unwrapUnaryGRPC([]byte{0, 0, 0}, http.Header{}, 1<<20); r != "invalid_encoding" {
		t.Fatalf("short frame reason=%q", r)
	}
	if _, _, _, r := unwrapUnaryGRPC([]byte{2, 0, 0, 0, 0}, http.Header{}, 1<<20); r != "invalid_encoding" {
		t.Fatalf("bad flag reason=%q", r)
	}
	if _, _, _, r := unwrapUnaryGRPC([]byte{0, 0, 0, 0, 10, 1, 2}, http.Header{}, 1<<20); r != "invalid_encoding" {
		t.Fatalf("truncated frame reason=%q", r)
	}
	gzFrame, _ := wrapUnaryGRPC(payload, true, "gzip")
	if _, _, _, r := unwrapUnaryGRPC(gzFrame, http.Header{}, 1<<20); r != "invalid_encoding" {
		t.Fatalf("missing Grpc-Encoding reason=%q", r)
	}
	if _, _, _, r := unwrapUnaryGRPC(gzFrame, http.Header{"Grpc-Encoding": {"identity"}}, 1<<20); r != "invalid_encoding" {
		t.Fatalf("identity Grpc-Encoding reason=%q", r)
	}
	if _, _, _, r := unwrapUnaryGRPC(gzFrame, http.Header{"Grpc-Encoding": {"snappy"}}, 1<<20); r != "unsupported_encoding" {
		t.Fatalf("unknown Grpc-Encoding reason=%q", r)
	}
	if _, _, _, r := unwrapUnaryGRPC(gzFrame, http.Header{"Grpc-Encoding": {"gzip"}}, 4); r != "body_limit" {
		t.Fatalf("body limit reason=%q, want body_limit", r)
	}
}

func TestOTLPProtobufHTTPWithGzip(t *testing.T) {
	var (
		mu       sync.Mutex
		received [][]byte
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if r.Header.Get("Content-Encoding") == "gzip" {
			zr, err := gzip.NewReader(bytes.NewReader(raw))
			if err != nil {
				http.Error(w, "bad gzip", 400)
				return
			}
			raw, _ = io.ReadAll(zr)
			zr.Close()
		}
		mu.Lock()
		received = append(received, raw)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	cfg, err := config.Read(strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	entries := "endpoints:\n" +
		"  - {id: local-codex-otlp-metrics, url: '" + upstream.URL + "/otlp/v1/metrics', format: otlp-metrics, operation: store}\n"
	if err := os.WriteFile(filepath.Join(dir, "local.yaml"), []byte(entries), 0o600); err != nil {
		t.Fatal(err)
	}
	cat, err := withEndpoints(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	finishCh := make(chan engine.Event, 4)
	sink := eventFunc(func(ev engine.Event) {
		if ev.Kind == engine.EventFinish {
			finishCh <- ev
		}
	})
	a := newAddon(t, cfg, cat, Services{
		State:   memoryStore(t, nil),
		Journal: sink,
		Capture: engine.CapturePolicy{Mode: engine.CaptureOriginals, MaxBodyBytes: 1 << 20, MaxFindings: 100, IncludeFindingValues: true},
	})
	addr := startGuardProxy(t, a, a.cfg.MaxBodyBytes)
	pu, _ := url.Parse("http://" + addr)
	client := testClient(t, &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true})

	// 1. Valid OTLP Metrics protobuf + gzip is masked and forwarded.
	protoPayload := guardOTLPMetricsProto(canaryEmail)
	req, _ := http.NewRequest(http.MethodPost, upstream.URL+"/otlp/v1/metrics", bytes.NewReader(gzipBytes(t, protoPayload)))
	req.Header.Set("Content-Type", "application/x-protobuf")
	req.Header.Set("Content-Encoding", "gzip")
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("OTLP protobuf HTTP status=%d, want 200", res.StatusCode)
	}

	mu.Lock()
	if len(received) != 1 {
		mu.Unlock()
		t.Fatalf("upstream received %d requests, want 1", len(received))
	}
	gotBody := received[0]
	mu.Unlock()
	if bytes.Contains(gotBody, []byte(canaryEmail)) {
		t.Fatalf("email leaked to upstream in protobuf: %q", gotBody)
	}
	if !bytes.Contains(gotBody, []byte("[dlp:")) {
		t.Fatalf("expected marker in upstream protobuf: %q", gotBody)
	}

	// Verify binary body was NOT captured as text even under CaptureOriginals.
	ev := <-finishCh
	if ev.Capture == nil || ev.Capture.OriginalRequest.Available || ev.Capture.ProtectedRequest.Available || !ev.Capture.OriginalRequest.TotalBytesKnown {
		t.Fatalf("binary protobuf leaked into capture: %+v", ev.Capture)
	}
	if len(ev.Findings) == 0 {
		t.Fatalf("expected findings in binary OTLP finish event")
	}

	// 2. Unknown LEN field in protobuf fails closed with 422 unsupported_input.
	badProto := guardPBString(999, "unknown payload "+canaryEmail)
	req2, _ := http.NewRequest(http.MethodPost, upstream.URL+"/otlp/v1/metrics", bytes.NewReader(badProto))
	req2.Header.Set("Content-Type", "application/x-protobuf")
	res2, err := client.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	reply2, _ := io.ReadAll(res2.Body)
	res2.Body.Close()
	if res2.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(string(reply2), `"reason":"unsupported_input"`) {
		t.Fatalf("unknown LEN field: %d %s", res2.StatusCode, reply2)
	}
	mu.Lock()
	countAfter := len(received)
	mu.Unlock()
	if countAfter != 1 {
		t.Fatalf("bad protobuf reached upstream (%d)", countAfter)
	}
}

func TestOTLPUnaryGRPCThroughMITM(t *testing.T) {
	var (
		mu               sync.Mutex
		receivedPayloads [][]byte
		upstreamCount    atomic.Int32
	)
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCount.Add(1)
		if r.ProtoMajor != 2 {
			t.Errorf("upstream expected HTTP/2, got HTTP/%d.%d", r.ProtoMajor, r.ProtoMinor)
		}
		raw, _ := io.ReadAll(r.Body)
		payload, _, _, reason := unwrapUnaryGRPC(raw, r.Header, 1<<20)
		if reason != "" {
			t.Errorf("upstream failed to unwrap gRPC request: %s", reason)
		}
		mu.Lock()
		receivedPayloads = append(receivedPayloads, payload)
		mu.Unlock()

		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
		w.WriteHeader(http.StatusOK)
		// Empty unary ExportLogsServiceResponse frame.
		_, _ = w.Write([]byte{0, 0, 0, 0, 0})
		w.Header().Set("Grpc-Status", "0")
		w.Header().Set("Grpc-Message", "")
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	t.Cleanup(upstream.Close)

	cfg, err := config.Read(strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	grpcPath := "/opentelemetry.proto.collector.logs.v1.LogsService/Export"
	entries := "endpoints:\n" +
		"  - {id: local-telemetry-grpc-logs, url: '" + upstream.URL + grpcPath + "', format: otlp-logs, operation: store}\n"
	if err := os.WriteFile(filepath.Join(dir, "local.yaml"), []byte(entries), 0o600); err != nil {
		t.Fatal(err)
	}
	cat, err := withEndpoints(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	a := newAddon(t, cfg, cat, Services{State: memoryStore(t, nil)})
	p, err := proxy.NewProxy(&proxy.Options{
		CaRootPath:        t.TempDir(),
		StreamLargeBodies: a.cfg.MaxBodyBytes + 1,
		SslInsecure:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	p.AddAddon(a)
	p.SetShouldInterceptRule(func(*http.Request) bool { return true })
	proxyAddr := serveTestProxy(t, p)

	pu, _ := url.Parse("http://" + proxyAddr)
	tr := &http.Transport{
		Proxy:             http.ProxyURL(pu),
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
	}
	t.Cleanup(tr.CloseIdleConnections)
	client := testClient(t, tr)

	// 1. Valid unary OTLP/gRPC Logs with Grpc-Encoding: gzip -> masked, upstream sees marker, client receives Grpc-Status: 0.
	protoPayload := guardOTLPLogsProto("prompt from " + canaryEmail)
	frame, err := wrapUnaryGRPC(protoPayload, true, "gzip")
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, upstream.URL+grpcPath, bytes.NewReader(frame))
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Grpc-Encoding", "gzip")
	req.Header.Set("TE", "trailers")
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	respBody, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if res.ProtoMajor != 2 || res.StatusCode != http.StatusOK {
		t.Fatalf("gRPC response: HTTP/%d %d", res.ProtoMajor, res.StatusCode)
	}
	if len(respBody) != 5 || binary.BigEndian.Uint32(respBody[1:5]) != 0 {
		t.Fatalf("unexpected gRPC response frame: %x", respBody)
	}
	if gotStatus := res.Trailer.Get("Grpc-Status"); gotStatus != "0" {
		t.Fatalf("Grpc-Status trailer = %q, want 0 (headers=%v trailers=%v)", gotStatus, res.Header, res.Trailer)
	}

	mu.Lock()
	if len(receivedPayloads) != 1 {
		mu.Unlock()
		t.Fatalf("upstream got %d payloads, want 1", len(receivedPayloads))
	}
	gotUpstream := receivedPayloads[0]
	mu.Unlock()
	if bytes.Contains(gotUpstream, []byte(canaryEmail)) {
		t.Fatalf("email leaked to gRPC upstream: %q", gotUpstream)
	}
	if !bytes.Contains(gotUpstream, []byte("[dlp:")) {
		t.Fatalf("expected marker in gRPC upstream payload: %q", gotUpstream)
	}

	// 2. Refusals on gRPC endpoints must return HTTP 200 + application/grpc + Grpc-Status != "0" + Grpc-Message in trailers.
	beforeCount := upstreamCount.Load()
	for _, tc := range []struct {
		name    string
		body    []byte
		headers http.Header
		wantMsg string
	}{
		{
			name:    "multi_frame",
			body:    append(append([]byte(nil), frame...), frame...),
			headers: http.Header{"Content-Type": {"application/grpc"}, "Grpc-Encoding": {"gzip"}, "TE": {"trailers"}},
			wantMsg: "unsupported_media_type",
		},
		{
			name:    "http_content_encoding_forbidden",
			body:    frame,
			headers: http.Header{"Content-Type": {"application/grpc"}, "Content-Encoding": {"gzip"}, "TE": {"trailers"}},
			wantMsg: "unsupported_encoding",
		},
		{
			name: "forbidden_bytes_value",
			body: func() []byte {
				// AnyValue.bytes_value = 7 (non-empty)
				raw := guardPBBytes(1, guardPBBytes(2, guardPBBytes(2, guardPBBytes(5, guardPBBytes(7, []byte{0xde, 0xad})))))
				f, _ := wrapUnaryGRPC(raw, false, "")
				return f
			}(),
			headers: http.Header{"Content-Type": {"application/grpc"}, "TE": {"trailers"}},
			wantMsg: "unsupported_input",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := http.NewRequest(http.MethodPost, upstream.URL+grpcPath, bytes.NewReader(tc.body))
			r.Header = tc.headers.Clone()
			resp, err := client.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("gRPC refusal status=%d, want 200", resp.StatusCode)
			}
			if ct := resp.Header.Get("Content-Type"); ct != "application/grpc" {
				t.Fatalf("gRPC refusal Content-Type=%q", ct)
			}
			if st := resp.Trailer.Get("Grpc-Status"); st == "" || st == "0" {
				t.Fatalf("gRPC refusal Grpc-Status=%q, want non-zero", st)
			}
			if msg := resp.Trailer.Get("Grpc-Message"); msg != tc.wantMsg {
				t.Fatalf("gRPC refusal Grpc-Message=%q, want %q", msg, tc.wantMsg)
			}
		})
	}
	if upstreamCount.Load() != beforeCount {
		t.Fatalf("refused gRPC requests reached upstream: before=%d after=%d", beforeCount, upstreamCount.Load())
	}
}

type eventFunc func(engine.Event)

func (f eventFunc) Emit(_ context.Context, ev engine.Event) error {
	f(ev)
	return nil
}
