package proxy

import (
	"bytes"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

func h2ProxyClient(t *testing.T, proxyAddr string, forceH2 bool) *http.Client {
	t.Helper()
	pu, err := url.Parse("http://" + proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{
		Proxy:             http.ProxyURL(pu),
		ForceAttemptHTTP2: forceH2,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
	}
	if !forceH2 {
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr}
}

func startH2Upstream(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(h)
	s.EnableHTTP2 = true
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func TestHTTP2TrailersBufferedGRPC(t *testing.T) {
	frame := []byte{0, 0, 0, 0, 4, 'g', 'r', 'p', 'c'}
	var upstreamProto atomic.Int32
	var upstreamTE atomic.Value
	up := startH2Upstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamProto.Store(int32(r.ProtoMajor))
		upstreamTE.Store(r.Header.Get("Te"))
		w.Header().Set("Content-Type", "application/grpc")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(frame)
		w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
		w.Header().Set(http.TrailerPrefix+"Grpc-Message", "ok")
	}))

	_, addr := px4Proxy(t, &Options{SslInsecure: true})
	client := h2ProxyClient(t, addr, true)

	req, err := http.NewRequest(http.MethodPost, up.URL+"/opentelemetry.proto.collector.logs.v1.LogsService/Export", bytes.NewReader(frame))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.ProtoMajor != 2 || upstreamProto.Load() != 2 {
		t.Fatalf("proto: client=%d upstream=%d, want 2", resp.ProtoMajor, upstreamProto.Load())
	}
	if got := upstreamTE.Load(); got != "trailers" {
		t.Fatalf("upstream TE header = %v, want trailers", got)
	}
	if !bytes.Equal(body, frame) {
		t.Fatalf("body = %x, want %x", body, frame)
	}
	if got := resp.Trailer.Get("Grpc-Status"); got != "0" {
		t.Fatalf("Grpc-Status trailer = %q, want 0 (all=%v)", got, resp.Trailer)
	}
	if got := resp.Trailer.Get("Grpc-Message"); got != "ok" {
		t.Fatalf("Grpc-Message trailer = %q, want ok", got)
	}
}

type streamForceAddon struct{ BaseAddon }

func (streamForceAddon) Responseheaders(f *Flow) { f.Stream = true }

func TestHTTP2TrailersStreaming(t *testing.T) {
	payload := bytes.Repeat([]byte("a"), 256)
	up := startH2Upstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/grpc")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		for i := 0; i < len(payload); i += 64 {
			_, _ = w.Write(payload[i : i+64])
			if flusher != nil {
				flusher.Flush()
			}
		}
		w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
		w.Header().Set(http.TrailerPrefix+"Grpc-Message", "streamed")
	}))

	cases := []struct {
		name   string
		opts   *Options
		addons []Addon
	}{
		{name: "large_body_threshold", opts: &Options{SslInsecure: true, StreamLargeBodies: 64}},
		{name: "forced_stream_addon", opts: &Options{SslInsecure: true}, addons: []Addon{&streamForceAddon{}}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, addr := px4Proxy(t, tc.opts, tc.addons...)
			client := h2ProxyClient(t, addr, true)
			resp, err := client.Post(up.URL+"/stream", "application/grpc", nil)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if resp.ProtoMajor != 2 || !bytes.Equal(body, payload) {
				t.Fatalf("proto=%d len(body)=%d", resp.ProtoMajor, len(body))
			}
			if got := resp.Trailer.Get("Grpc-Status"); got != "0" {
				t.Fatalf("Grpc-Status = %q, want 0 (all=%v)", got, resp.Trailer)
			}
			if got := resp.Trailer.Get("Grpc-Message"); got != "streamed" {
				t.Fatalf("Grpc-Message = %q, want streamed", got)
			}
		})
	}
}

func TestHTTP2TrailersOnlyGRPC(t *testing.T) {
	t.Run("header_status_only", func(t *testing.T) {
		up := startH2Upstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/grpc")
			w.Header().Set("Grpc-Status", "14")
			w.Header().Set("Grpc-Message", "unavailable")
			w.WriteHeader(http.StatusOK)
		}))
		_, addr := px4Proxy(t, &Options{SslInsecure: true})
		resp, err := h2ProxyClient(t, addr, true).Post(up.URL+"/err", "application/grpc", nil)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if len(body) != 0 || resp.Header.Get("Grpc-Status") != "14" || resp.Header.Get("Grpc-Message") != "unavailable" {
			t.Fatalf("headers=%v trailers=%v body=%x", resp.Header, resp.Trailer, body)
		}
	})

	t.Run("empty_body_with_trailer", func(t *testing.T) {
		up := startH2Upstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/grpc")
			w.WriteHeader(http.StatusOK)
			w.Header().Set(http.TrailerPrefix+"Grpc-Status", "14")
			w.Header().Set(http.TrailerPrefix+"Grpc-Message", "trailer-only")
		}))
		_, addr := px4Proxy(t, &Options{SslInsecure: true})
		resp, err := h2ProxyClient(t, addr, true).Post(up.URL+"/err", "application/grpc", nil)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if len(body) != 0 || resp.Trailer.Get("Grpc-Status") != "14" || resp.Trailer.Get("Grpc-Message") != "trailer-only" {
			t.Fatalf("headers=%v trailers=%v body=%x", resp.Header, resp.Trailer, body)
		}
	})
}

type localTrailerAddon struct {
	BaseAddon
	inRequest bool
	body      []byte
}

func (a localTrailerAddon) reply(f *Flow) {
	f.Response = &Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/grpc"}},
		Body:       a.body,
		// Intentionally non-canonical key to verify canonicalization with TrailerPrefix.
		Trailer: http.Header{"grpc-status": {"0"}, "Grpc-Message": {"dropped"}},
	}
}

func (a localTrailerAddon) Requestheaders(f *Flow) {
	if !a.inRequest && f.Request.Method != http.MethodConnect {
		a.reply(f)
	}
}

func (a localTrailerAddon) Request(f *Flow) {
	if a.inRequest {
		a.reply(f)
	}
}

func TestHTTP2LocalAddonResponseTrailers(t *testing.T) {
	var hits atomic.Int32
	up := startH2Upstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))

	cases := []struct {
		name      string
		inRequest bool
		body      []byte
	}{
		{name: "requestheaders_with_frame", inRequest: false, body: []byte{0, 0, 0, 0, 0}},
		{name: "requestheaders_empty_body", inRequest: false, body: nil},
		{name: "request_with_frame", inRequest: true, body: []byte{0, 0, 0, 0, 0}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hits.Store(0)
			_, addr := px4Proxy(t, &Options{SslInsecure: true}, &localTrailerAddon{inRequest: tc.inRequest, body: tc.body})
			resp, err := h2ProxyClient(t, addr, true).Post(up.URL+"/sinkhole", "application/grpc", bytes.NewReader([]byte{0, 0, 0, 0, 0}))
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if hits.Load() != 0 {
				t.Fatalf("upstream was called %d times", hits.Load())
			}
			if resp.StatusCode != http.StatusOK || !bytes.Equal(body, tc.body) {
				t.Fatalf("status=%d body=%x", resp.StatusCode, body)
			}
			if got := resp.Trailer.Get("Grpc-Status"); got != "0" {
				t.Fatalf("Grpc-Status = %q, want 0 (all=%v)", got, resp.Trailer)
			}
			if got := resp.Trailer.Get("Grpc-Message"); got != "dropped" {
				t.Fatalf("Grpc-Message = %q, want dropped", got)
			}
		})
	}
}

type replaceResponseAddon struct{ BaseAddon }

func (replaceResponseAddon) Response(f *Flow) {
	f.Response = &Response{
		StatusCode: http.StatusBadGateway,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       []byte(`{"reason":"aborted"}`),
	}
}

func TestHTTP2AddonReplacementDoesNotLeakUpstreamTrailers(t *testing.T) {
	up := startH2Upstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/grpc")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte{0, 0, 0, 0, 0})
		w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
	}))

	_, addr := px4Proxy(t, &Options{SslInsecure: true}, &replaceResponseAddon{})
	resp, err := h2ProxyClient(t, addr, true).Post(up.URL+"/abort", "application/grpc", nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "aborted") {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	if len(resp.Trailer) != 0 {
		t.Fatalf("replaced response leaked upstream trailers: %v", resp.Trailer)
	}
}

func TestPreDeclaredTrailersH2AndH1(t *testing.T) {
	up := startH2Upstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "X-Checksum")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "payload")
		w.Header().Set("X-Checksum", "abc123")
	}))

	for _, forceH2 := range []bool{true, false} {
		name := "http1"
		if forceH2 {
			name = "http2"
		}
		t.Run(name, func(t *testing.T) {
			_, addr := px4Proxy(t, &Options{SslInsecure: true})
			resp, err := h2ProxyClient(t, addr, forceH2).Get(up.URL + "/checksum")
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if string(body) != "payload" {
				t.Fatalf("body = %q, want payload", body)
			}
			if got := resp.Trailer.Values("X-Checksum"); !reflect.DeepEqual(got, []string{"abc123"}) {
				t.Fatalf("X-Checksum trailer = %v, want [abc123] (all=%v)", got, resp.Trailer)
			}
		})
	}
}
