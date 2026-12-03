package guard

import (
	"bytes"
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
	"sync/atomic"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/policystore"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"llm-guard/internal/config"
)

func TestTelemetryPolicyMatrixAndHotReload(t *testing.T) {
	var upstreamHits atomic.Int32
	var functionalHits atomic.Int32

	const (
		pathJSON       = "/api/event_logging/batch"
		pathProto      = "/otlp/v1/metrics"
		pathGRPC       = "/opentelemetry.proto.collector.logs.v1.LogsService/Export"
		pathClearcut   = "/log"
		pathFunctional = "/backend-api/wham/tasks"
	)

	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if r.URL.Path == pathFunctional {
			functionalHits.Add(1)
			if bytes.Contains(raw, []byte(canaryEmail)) {
				t.Errorf("functional store endpoint leaked email: %s", raw)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		upstreamHits.Add(1)
		switch r.URL.Path {
		case pathGRPC:
			payload, _, _, reason := unwrapUnaryGRPC(raw, r.Header, 1<<20)
			if reason != "" {
				t.Errorf("upstream gRPC unwrap: %s", reason)
			}
			if bytes.Contains(payload, []byte(canaryEmail)) {
				t.Errorf("gRPC telemetry leaked email")
			}
			w.Header().Set("Content-Type", "application/grpc")
			w.Header().Set("Trailer", "Grpc-Status")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte{0, 0, 0, 0, 0})
			w.Header().Set("Grpc-Status", "0")
		case pathProto:
			if bytes.Contains(raw, []byte(canaryEmail)) {
				t.Errorf("proto telemetry leaked email")
			}
			w.Header().Set("Content-Type", "application/x-protobuf")
			w.WriteHeader(http.StatusOK)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	t.Cleanup(upstream.Close)

	cfg, err := config.Read(strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	entries := "endpoints:\n" +
		"  - {id: tel-json, url: '" + upstream.URL + pathJSON + "', format: json, operation: store, telemetry: true}\n" +
		"  - {id: tel-proto, url: '" + upstream.URL + pathProto + "', format: otlp-metrics, operation: store, telemetry: true}\n" +
		"  - {id: tel-grpc, url: '" + upstream.URL + pathGRPC + "', format: otlp-logs, operation: store, telemetry: true}\n" +
		"  - {id: tel-clearcut, url: '" + upstream.URL + pathClearcut + "', support: unsupported, telemetry: true}\n" +
		"  - {id: func-tasks, url: '" + upstream.URL + pathFunctional + "', format: json, operation: store}\n"
	if err := os.WriteFile(filepath.Join(dir, "local.yaml"), []byte(entries), 0o600); err != nil {
		t.Fatal(err)
	}
	cat, err := withEndpoints(t, dir)
	if err != nil {
		t.Fatal(err)
	}

	jStore, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { jStore.Close() })
	jWriter := journal.NewWriter(jStore, true, true)
	t.Cleanup(func() { jWriter.Close() })
	jSink := journal.NewSink(jWriter)

	a := newAddon(t, cfg, cat, Services{
		State:   memoryStore(t, nil),
		Journal: jSink,
		Capture: engine.CapturePolicy{Mode: engine.CaptureOriginals, MaxBodyBytes: 1 << 20, MaxFindings: 100, IncludeFindingValues: true},
	})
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

	jsonBody := []byte(`{"events":[{"email":"` + canaryEmail + `"}]}`)
	protoBody := guardOTLPMetricsProto(canaryEmail)
	grpcFrame, err := wrapUnaryGRPC(guardOTLPLogsProto("log "+canaryEmail), false, "")
	if err != nil {
		t.Fatal(err)
	}
	clearcutBody := []byte{0x08, 0x01, 0x12, 0x04, 't', 'e', 's', 't'}
	funcBody := []byte(`{"task":"mail ` + canaryEmail + `"}`)

	doPost := func(path, contentType string, body []byte, extra http.Header) (*http.Response, []byte) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, upstream.URL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		for k, vv := range extra {
			req.Header[k] = append([]string(nil), vv...)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		out, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		return res, out
	}

	// --- Phase 1: telemetry: mask (default) ---
	// Supported telemetry formats mask & forward; support: unsupported obeys on_unsupported (block -> 422).
	if res, _ := doPost(pathJSON, "application/json", jsonBody, nil); res.StatusCode != 200 {
		t.Fatalf("mask/json: %d", res.StatusCode)
	}
	if res, _ := doPost(pathProto, "application/x-protobuf", protoBody, nil); res.StatusCode != 200 {
		t.Fatalf("mask/proto: %d", res.StatusCode)
	}
	if res, _ := doPost(pathGRPC, "application/grpc", grpcFrame, http.Header{"TE": {"trailers"}}); res.StatusCode != 200 || res.Trailer.Get("Grpc-Status") != "0" {
		t.Fatalf("mask/grpc: %d status=%q", res.StatusCode, res.Trailer.Get("Grpc-Status"))
	}
	if res, body := doPost(pathClearcut, "application/octet-stream", clearcutBody, nil); res.StatusCode != 422 || !strings.Contains(string(body), "unsupported_operation") {
		t.Fatalf("mask/clearcut: %d %s", res.StatusCode, body)
	}
	if upstreamHits.Load() != 3 {
		t.Fatalf("mask phase upstream hits = %d, want 3", upstreamHits.Load())
	}

	// --- Phase 2: hot-reload to telemetry: drop (even with on_unsupported: pass!) ---
	setPolicy(t, a, func(p *policystore.RuntimePolicy) {
		p.Security.Telemetry = policystore.TelemetryDrop
		p.Security.OnUnsupported = policystore.Pass
		p.Security.AuditRequired = true
	})
	beforeDrop := upstreamHits.Load()

	// JSON -> 200 "{}"
	if res, body := doPost(pathJSON, "application/json", jsonBody, nil); res.StatusCode != 200 || res.Header.Get("Content-Type") != "application/json" || string(body) != "{}" {
		t.Fatalf("drop/json: %d ct=%q body=%q", res.StatusCode, res.Header.Get("Content-Type"), body)
	}
	// Protobuf -> 200 empty application/x-protobuf
	if res, body := doPost(pathProto, "application/x-protobuf", protoBody, nil); res.StatusCode != 200 || res.Header.Get("Content-Type") != "application/x-protobuf" || len(body) != 0 {
		t.Fatalf("drop/proto: %d ct=%q len=%d", res.StatusCode, res.Header.Get("Content-Type"), len(body))
	}
	// gRPC -> 200 5-byte empty frame + Grpc-Status: 0
	if res, body := doPost(pathGRPC, "application/grpc", grpcFrame, http.Header{"TE": {"trailers"}}); res.StatusCode != 200 || res.Header.Get("Content-Type") != "application/grpc" || len(body) != 5 || binary.BigEndian.Uint32(body[1:5]) != 0 || res.Trailer.Get("Grpc-Status") != "0" {
		t.Fatalf("drop/grpc: %d ct=%q body=%x trailer=%v", res.StatusCode, res.Header.Get("Content-Type"), body, res.Trailer)
	}
	// Unsupported Clearcut -> 200 empty body (sinkholed even with support: unsupported + on_unsupported: pass!)
	if res, body := doPost(pathClearcut, "application/octet-stream", clearcutBody, nil); res.StatusCode != 200 || len(body) != 0 {
		t.Fatalf("drop/clearcut: %d body=%q", res.StatusCode, body)
	}
	if upstreamHits.Load() != beforeDrop {
		t.Fatalf("drop phase leaked %d requests to upstream", upstreamHits.Load()-beforeDrop)
	}
	// Functional store endpoint is NOT affected by telemetry: drop!
	if res, _ := doPost(pathFunctional, "application/json", funcBody, nil); res.StatusCode != 200 || functionalHits.Load() != 1 {
		t.Fatalf("drop/functional: status=%d hits=%d", res.StatusCode, functionalHits.Load())
	}

	// Verify journal recorded dropped flows with status="dropped", reason="telemetry_dropped" and no stored bodies.
	deadline := time.Now().Add(3 * time.Second)
	var droppedPage journal.FlowPage
	for time.Now().Before(deadline) {
		droppedPage, err = jStore.Flows(context.Background(), journal.FlowQuery{Status: "dropped", Limit: 20})
		if err == nil && len(droppedPage.Items) >= 4 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if len(droppedPage.Items) != 4 {
		t.Fatalf("journal dropped flows = %d, want 4", len(droppedPage.Items))
	}
	for _, item := range droppedPage.Items {
		rec, err := jStore.Flow(journal.WithOriginals(context.Background()), item.ID)
		if err != nil {
			t.Fatal(err)
		}
		if rec.Status != "dropped" || rec.Reason != "telemetry_dropped" {
			t.Errorf("dropped record %s: status=%q reason=%q", item.ID, rec.Status, rec.Reason)
		}
		if rec.OriginalRequest.Available || rec.SentRequest.Available {
			t.Errorf("dropped record %s stored body bytes: orig=%v sent=%v", item.ID, rec.OriginalRequest.Available, rec.SentRequest.Available)
		}
	}

	// --- Phase 3: hot-reload to telemetry: block (on_unsupported: pass MUST NOT bypass!) ---
	setPolicy(t, a, func(p *policystore.RuntimePolicy) {
		p.Security.Telemetry = policystore.TelemetryBlock
		p.Security.OnUnsupported = policystore.Pass
	})
	beforeBlock := upstreamHits.Load()

	if res, body := doPost(pathJSON, "application/json", jsonBody, nil); res.StatusCode != 422 || !strings.Contains(string(body), `"reason":"telemetry_blocked"`) {
		t.Fatalf("block/json: %d %s", res.StatusCode, body)
	}
	if res, body := doPost(pathProto, "application/x-protobuf", protoBody, nil); res.StatusCode != 422 || !strings.Contains(string(body), `"reason":"telemetry_blocked"`) {
		t.Fatalf("block/proto: %d %s", res.StatusCode, body)
	}
	if res, _ := doPost(pathGRPC, "application/grpc", grpcFrame, http.Header{"TE": {"trailers"}}); res.StatusCode != 200 || res.Trailer.Get("Grpc-Status") != "7" || res.Trailer.Get("Grpc-Message") != "telemetry_blocked" {
		t.Fatalf("block/grpc: %d trailer=%v", res.StatusCode, res.Trailer)
	}
	if res, body := doPost(pathClearcut, "application/octet-stream", clearcutBody, nil); res.StatusCode != 422 || !strings.Contains(string(body), `"reason":"telemetry_blocked"`) {
		t.Fatalf("block/clearcut: %d %s", res.StatusCode, body)
	}
	if upstreamHits.Load() != beforeBlock {
		t.Fatalf("block phase leaked %d requests to upstream", upstreamHits.Load()-beforeBlock)
	}
	// Functional store endpoint is STILL not affected by telemetry: block!
	if res, _ := doPost(pathFunctional, "application/json", funcBody, nil); res.StatusCode != 200 || functionalHits.Load() != 2 {
		t.Fatalf("block/functional: status=%d hits=%d", res.StatusCode, functionalHits.Load())
	}

	// --- Phase 4: WebSocket upgrade to telemetry endpoint does not fall through to websocket_unsupported ---
	for _, tc := range []struct {
		mode       string
		wantStatus int
		wantReason string
	}{
		{policystore.TelemetryDrop, 200, ""},
		{policystore.TelemetryBlock, 422, "telemetry_blocked"},
	} {
		setPolicy(t, a, func(p *policystore.RuntimePolicy) { p.Security.Telemetry = tc.mode })
		u, _ := url.Parse(upstream.URL + pathJSON)
		f := &proxy.Flow{
			Request: &proxy.Request{
				Method: http.MethodGet,
				URL:    u,
				Header: http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}},
			},
		}
		a.Requestheaders(f)
		if f.Response == nil || f.Response.StatusCode != tc.wantStatus {
			t.Fatalf("ws upgrade under %s: resp=%+v", tc.mode, f.Response)
		}
		if tc.wantReason != "" && !strings.Contains(string(f.Response.Body), tc.wantReason) {
			t.Fatalf("ws upgrade under %s: body=%s, want %s", tc.mode, f.Response.Body, tc.wantReason)
		}
	}

	// --- Phase 5: hot-reload back to telemetry: mask restores normal masking ---
	setPolicy(t, a, func(p *policystore.RuntimePolicy) {
		p.Security.Telemetry = policystore.TelemetryMask
		p.Security.OnUnsupported = policystore.Block
	})
	if res, _ := doPost(pathJSON, "application/json", jsonBody, nil); res.StatusCode != 200 || upstreamHits.Load() != beforeBlock+1 {
		t.Fatalf("mask-restored/json: status=%d hits=%d", res.StatusCode, upstreamHits.Load())
	}
}
