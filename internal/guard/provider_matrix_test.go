package guard

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"syscall"
	"time"

	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine/domain"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
)

const matrixPlain = "ada@lab.test"
const syntheticEmailMarker = "[dlp:login:7P-l_po_]@[dlp:domain:O88xZYid]"

type providerCase struct {
	Name              string
	Request, Response json.RawMessage
	Events            []json.RawMessage
}
type providerOperation struct {
	ID, URL, Format string
	Cases           []providerCase
}

func matrixFixtures(t *testing.T) []providerOperation {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	paths, e := filepath.Glob(filepath.Join(filepath.Dir(file), "../../testdata/providers/*/*/exchange.json"))
	if e != nil || len(paths) == 0 {
		t.Fatal("provider fixtures missing", e)
	}
	var result []providerOperation
	for _, p := range paths {
		b, e := os.ReadFile(p)
		if e != nil {
			t.Fatal(e)
		}
		var op providerOperation
		if e = json.Unmarshal(b, &op); e != nil {
			t.Fatal(p, e)
		}
		if op.ID == "" || len(op.Cases) == 0 {
			t.Fatal("empty fixture", p)
		}
		result = append(result, op)
	}
	return result
}
func matrixAddon(t *testing.T) *Addon {
	t.Helper()
	a, _ := fixtureAddon(t)
	var key [32]byte
	for i := range key {
		key[i] = byte(i)
	}
	a.key = domain.NewSessionKey(key)
	return a
}
func compactMatrixJSON(t *testing.T, raw []byte) string {
	t.Helper()
	var b bytes.Buffer
	if e := json.Compact(&b, raw); e != nil {
		t.Fatal(e)
	}
	return b.String()
}
func matrixReply(t *testing.T, c providerCase) string {
	t.Helper()
	if len(c.Events) == 0 {
		return compactMatrixJSON(t, c.Response)
	}
	var stream strings.Builder
	for _, event := range c.Events {
		data := compactMatrixJSON(t, event)
		if data == `"[DONE]"` {
			data = "[DONE]"
		}
		fmt.Fprintf(&stream, "data: %s\n\n", data)
	}
	return stream.String()
}

// The same synthetic provider handles the in-process and native transports.
func matrixProvider(t *testing.T, c providerCase, unsupported bool, count *atomic.Int32) http.Handler {
	t.Helper()
	want := compactMatrixJSON(t, c.Request)
	body := matrixReply(t, c)
	if !unsupported {
		if !strings.Contains(want, matrixPlain) || !strings.Contains(body, matrixPlain) {
			t.Fatal("fixture must exercise both directions", c.Name)
		}
		want = strings.ReplaceAll(want, matrixPlain, syntheticEmailMarker)
		body = strings.ReplaceAll(body, matrixPlain, syntheticEmailMarker)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		received, e := io.ReadAll(r.Body)
		if e != nil || string(received) != want {
			t.Errorf("synthetic upstream received %s; want %s, error %v", received, want, e)
		}
		media := "application/json"
		if len(c.Events) > 0 {
			media = "text/event-stream"
		}
		w.Header().Set("Content-Type", media)
		io.WriteString(w, body)
	})
}
func localMatrixExchange(t *testing.T, a *Addon, op providerOperation, c providerCase, h http.Handler) (int, string) {
	t.Helper()
	f := flowFor("/", compactMatrixJSON(t, c.Request))
	u, e := url.Parse(op.URL)
	if e != nil {
		t.Fatal(e)
	}
	f.Request.URL = u
	a.Requestheaders(f)
	defer a.release(f)
	a.Request(f)
	if f.Response != nil {
		return f.Response.StatusCode, string(f.Response.Body)
	}
	recorder := httptest.NewRecorder()
	req := httptest.NewRequest("POST", op.URL, bytes.NewReader(f.Request.Body))
	h.ServeHTTP(recorder, req)
	res := recorder.Result()
	defer res.Body.Close()
	f.Response = &proxy.Response{StatusCode: res.StatusCode, Header: res.Header}
	a.Responseheaders(f)
	var src io.Reader
	if f.Stream {
		src = res.Body
	} else {
		f.Response.Body, e = io.ReadAll(res.Body)
		if e != nil {
			t.Fatal(e)
		}
		a.Response(f)
	}
	out := a.StreamResponseModifier(f, src)
	if out == nil {
		out = bytes.NewReader(f.Response.Body)
	}
	data, e := io.ReadAll(out)
	if e != nil {
		t.Fatal(e)
	}
	return res.StatusCode, string(data)
}
func checkMatrixResult(t *testing.T, c providerCase, blocked bool, calls int32, status int, body string) {
	t.Helper()
	if blocked {
		if calls != 0 || status != 422 || body != `{"reason":"unsupported_operation"}` {
			t.Fatal("block", calls, status, body)
		}
		return
	}
	if expected := matrixReply(t, c); status != 200 || calls != 1 || body != expected {
		t.Fatalf("client received %d %q (%d deliveries), want %q", status, body, calls, expected)
	}
}

func TestSyntheticProviderMatrix(t *testing.T) {
	ops := matrixFixtures(t)
	a := matrixAddon(t)
	dir := t.TempDir()
	if e := os.WriteFile(filepath.Join(dir, "team.yaml"), []byte("endpoints:\n  - {id: team-custom, url: 'https://assistant.team.test/gateway/ask', format: openai-responses}\n"), 0600); e != nil {
		t.Fatal(e)
	}
	var err error
	a.rules, err = rulesmgr.NewWithEndpoints(t.TempDir(), false, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	registered := []string{}
	for _, entry := range a.rules.Snapshot().Endpoints.Entries() {
		registered = append(registered, entry.ID)
	}
	slices.Sort(registered)
	fixtureIDs := []string{}
	for _, op := range ops {
		fixtureIDs = append(fixtureIDs, op.ID)
	}
	slices.Sort(fixtureIDs)
	if !slices.Equal(fixtureIDs, registered) {
		t.Fatalf("fixture/catalog mismatch: %v / %v", fixtureIDs, registered)
	}
	for _, op := range ops {
		t.Run(op.ID, func(t *testing.T) {
			u, e := url.Parse(op.URL)
			if e != nil {
				t.Fatal(e)
			}
			entry, ok := a.rules.Snapshot().Endpoints.Match(u)
			if !ok || entry.ID != op.ID || (op.Format == "unsupported") != (entry.Support == "unsupported") || op.Format != "unsupported" && entry.Format != domain.WireFormat(op.Format) {
				t.Fatal("route mismatch", entry, op)
			}
			for _, c := range op.Cases {
				policies := []string{"block"}
				if op.Format == "unsupported" {
					policies = []string{"block", "pass"}
				}
				for _, policy := range policies {
					t.Run(c.Name+"/"+policy, func(t *testing.T) {
						a.cfg.Unsupported = policy
						var count atomic.Int32
						h := matrixProvider(t, c, op.Format == "unsupported", &count)
						status, body := localMatrixExchange(t, a, op, c, h)
						checkMatrixResult(t, c, op.Format == "unsupported" && policy == "block", count.Load(), status, body)
					})
				}
			}
		})
	}
}

// TestSyntheticProviderMatrixNative uses TLS on both legs. Only the synthetic
// operation paths are registered; all destinations and responses stay local.
func TestSyntheticProviderMatrixNative(t *testing.T) {
	for _, policy := range []string{"block", "pass"} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			t.Skipf("loopback unavailable: %v", err)
		}
		if err != nil {
			t.Fatal(err)
		}
		addr := listener.Addr().String()
		listener.Close()
		t.Run(policy, func(t *testing.T) { nativeProviderMatrix(t, policy, addr) })
	}
}

func nativeProviderMatrix(t *testing.T, policy, addr string) {
	var err error
	mux := http.NewServeMux()
	upstream := httptest.NewTLSServer(mux)
	defer upstream.Close()
	ops := matrixFixtures(t)
	a := matrixAddon(t)
	a.cfg.Unsupported = policy
	dir := t.TempDir()
	var yaml strings.Builder
	yaml.WriteString("endpoints:\n")
	for _, op := range ops {
		u, err := url.Parse(op.URL)
		if err != nil {
			t.Fatal(err)
		}
		// Keep the provider path, including Gemini's operation suffix for SSE admission.
		path := "/" + op.ID + u.EscapedPath()
		option := "format: " + op.Format
		if op.Format == "unsupported" {
			option = "support: unsupported"
		}
		fmt.Fprintf(&yaml, "  - {id: local-%s, url: '%s%s', %s}\n", op.ID, upstream.URL, path, option)
	}
	if err = os.WriteFile(filepath.Join(dir, "local.yaml"), []byte(yaml.String()), 0600); err != nil {
		t.Fatal(err)
	}
	a.rules, err = rulesmgr.NewWithEndpoints(t.TempDir(), false, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	// The upstream is a one-off httptest certificate. The client validates the
	// downstream TLS certificate against the generated, test-only proxy CA.
	p, err := proxy.NewProxy(&proxy.Options{Addr: addr, CaRootPath: t.TempDir(), SslInsecure: true, StreamLargeBodies: a.cfg.MaxBodyBytes + 1})
	if err != nil {
		t.Fatal(err)
	}
	p.SetShouldInterceptRule(func(*http.Request) bool { return true })
	p.SetUpstreamProxy(func(*http.Request) (*url.URL, error) { return nil, nil })
	p.AddAddon(a)
	done := make(chan error, 1)
	go func() { done <- p.Start() }()
	defer func() {
		p.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("proxy shutdown timed out")
		}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, e := net.DialTimeout("tcp", addr, 50*time.Millisecond)
		if e == nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(e)
		}
		time.Sleep(10 * time.Millisecond)
	}
	ca := p.GetCertificate()
	pool := x509.NewCertPool()
	pool.AddCert(&ca)
	pu, _ := url.Parse("http://" + addr)
	tr := &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: pool}, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: 5 * time.Second}
	// Each handler has an immutable case. The case is selected by
	// query parameters which intentionally do not affect endpoint matching.
	for _, op := range ops {
		u, _ := url.Parse(op.URL)
		path := "/" + op.ID + u.EscapedPath()
		handlers := map[string]http.Handler{}
		counts := map[string]*atomic.Int32{}
		for _, c := range op.Cases {
			key := c.Name
			counts[key] = new(atomic.Int32)
			handlers[key] = matrixProvider(t, c, op.Format == "unsupported", counts[key])
		}
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			h := handlers[r.URL.Query().Get("case")]
			if h == nil {
				t.Error("unknown fixture")
				w.WriteHeader(400)
				return
			}
			h.ServeHTTP(w, r)
		})
		for _, c := range op.Cases {
			if op.Format != "unsupported" && policy == "pass" {
				continue
			}
			t.Run(op.ID+"/"+c.Name+"/"+policy, func(t *testing.T) {
				query := u.Query()
				query.Set("case", c.Name)
				resp, e := client.Post(upstream.URL+path+"?"+query.Encode(), "application/json", strings.NewReader(compactMatrixJSON(t, c.Request)))
				if e != nil {
					t.Fatal(e)
				}
				defer resp.Body.Close()
				body, e := io.ReadAll(resp.Body)
				if e != nil {
					t.Fatal(e)
				}
				checkMatrixResult(t, c, op.Format == "unsupported" && policy == "block", counts[c.Name].Load(), resp.StatusCode, string(body))
			})
		}
	}
}
