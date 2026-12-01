package guard

import (
	"cmp"
	"crypto/tls"
	"crypto/x509"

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

	"github.com/andreeyka/llm-guard/console/endpoints"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"llm-guard/internal/config"
)

const matrixPlain = "ada@lab.test"
const syntheticEmailMarker = "[dlp:login:7P-l_po_]@[dlp:domain:O88xZYid]"

type providerCase struct {
	Name              string
	Request, Response json.RawMessage
	Events            []json.RawMessage
}

// providerOperation is one registered operation. Format "unsupported"
// marks an operation refused under on_unsupported, "files" one refused
// under file_operations; Operation is generate when empty.
type providerOperation struct {
	ID, URL, Format, Operation string
	Cases                      []providerCase
}

// refusal is the policy knob of an operation the proxy cannot mask, with
// the reason its refusal carries; empty for a masked operation.
func (op providerOperation) refusal() string {
	switch op.Format {
	case "unsupported":
		return "unsupported_operation"
	case "files":
		return reasonFileOperation
	}
	return ""
}

// restored reports whether the operation's answer is restored.
func (op providerOperation) restored() bool {
	return op.Operation == "" || op.Operation == "generate" || op.Operation == "complete"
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

// matrixAddon runs on the synthetic marker key, whose markers the fixtures name.
func matrixAddon(t *testing.T, rules *rulesmgr.Manager, edits ...func(*config.Config)) *Addon {
	t.Helper()
	if rules == nil {
		rules = fixtureRules(t)
	}
	a, err := New(fixtureConfig(t, edits...), rules, syntheticKey(), Services{State: memoryStore(t, nil)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	return a
}

// syntheticKey is the marker key 0, 1, …, 31.
func syntheticKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	return key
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
// A masked operation must receive every plain value as its marker; a
// restored answer carries markers back, any other answer none.
func matrixProvider(t *testing.T, op providerOperation, c providerCase, count *atomic.Int32) http.Handler {
	t.Helper()
	want := compactMatrixJSON(t, c.Request)
	body := matrixReply(t, c)
	if op.refusal() == "" {
		if !strings.Contains(want, matrixPlain) || op.restored() != strings.Contains(body, matrixPlain) {
			t.Fatal("fixture must exercise every direction its operation has", c.Name)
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
	defer a.FlowFinished(f, 0, true)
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
func checkMatrixResult(t *testing.T, c providerCase, blocked string, calls int32, status int, body string) {
	t.Helper()
	if blocked != "" {
		if calls != 0 || status != 422 || body != `{"reason":"`+blocked+`"}` {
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
	dir := t.TempDir()
	if e := os.WriteFile(filepath.Join(dir, "team.yaml"), []byte("endpoints:\n  - {id: team-custom, url: 'https://assistant.team.test/gateway/ask', format: openai-responses}\n"), 0600); e != nil {
		t.Fatal(e)
	}
	rules, err := rulesmgr.NewWithEndpoints(t.TempDir(), false, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	a := matrixAddon(t, rules)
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
			support := map[string]string{"unsupported": "unsupported", "files": "files"}[op.Format]
			if !ok || entry.ID != op.ID || cmp.Or(support, "supported") != entry.Support || support == "" && string(entry.Format) != op.Format ||
				string(entry.Operation) != cmp.Or(op.Operation, "generate") {
				t.Fatal("route mismatch", entry, op)
			}
			for _, c := range op.Cases {
				policies := []string{"block"}
				if op.refusal() != "" {
					policies = []string{"block", "pass"}
				}
				for _, policy := range policies {
					t.Run(c.Name+"/"+policy, func(t *testing.T) {
						a.cfg.Unsupported, a.cfg.FileOperations = policy, map[string]string{"block": "block", "pass": "allow"}[policy]
						var count atomic.Int32
						h := matrixProvider(t, op, c, &count)
						status, body := localMatrixExchange(t, a, op, c, h)
						checkMatrixResult(t, c, map[bool]string{true: op.refusal()}[policy == "block"], count.Load(), status, body)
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
		t.Run(policy, func(t *testing.T) { nativeProviderMatrix(t, policy) })
	}
}

func nativeProviderMatrix(t *testing.T, policy string) {
	var err error
	catalog, err := endpoints.Load(endpoints.Builtin, nil)
	if err != nil {
		t.Fatal(err)
	}
	streams := make(map[string]bool)
	for _, entry := range catalog.Entries() {
		streams[entry.ID] = entry.Stream
	}
	mux := http.NewServeMux()
	upstream := httptest.NewTLSServer(mux)
	defer upstream.Close()
	ops := matrixFixtures(t)
	dir := t.TempDir()
	var yaml strings.Builder
	yaml.WriteString("endpoints:\n")
	for _, op := range ops {
		u, err := url.Parse(op.URL)
		if err != nil {
			t.Fatal(err)
		}
		// Keep the provider path and its registry-declared streaming behavior.
		path := "/" + op.ID + u.EscapedPath()
		option := "format: " + op.Format
		if op.refusal() != "" {
			option = "support: " + op.Format
		}
		if op.Operation != "" {
			option += ", operation: " + op.Operation
		}
		if streams[op.ID] {
			option += ", stream: true"
		}
		fmt.Fprintf(&yaml, "  - {id: local-%s, url: '%s%s', %s}\n", op.ID, upstream.URL, path, option)
	}
	if err = os.WriteFile(filepath.Join(dir, "local.yaml"), []byte(yaml.String()), 0600); err != nil {
		t.Fatal(err)
	}
	rules, err := rulesmgr.NewWithEndpoints(t.TempDir(), false, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	a := matrixAddon(t, rules, func(c *config.Config) {
		c.Unsupported, c.FileOperations = policy, map[string]string{"block": "block", "pass": "allow"}[policy]
	})
	// The upstream is a one-off httptest certificate. The client validates the
	// downstream TLS certificate against the generated, test-only proxy CA.
	p, err := proxy.NewProxy(&proxy.Options{CaRootPath: t.TempDir(), SslInsecure: true, StreamLargeBodies: a.cfg.MaxBodyBytes + 1})
	if err != nil {
		t.Fatal(err)
	}
	p.SetShouldInterceptRule(func(*http.Request) bool { return true })
	p.SetUpstreamProxy(func(*http.Request) (*url.URL, error) { return nil, nil })
	p.AddAddon(a)
	addr := serveTestProxy(t, p)
	ca := p.GetCertificate()
	pool := x509.NewCertPool()
	pool.AddCert(&ca)
	pu, _ := url.Parse("http://" + addr)
	tr := &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: pool}, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := testClient(t, tr)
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
			handlers[key] = matrixProvider(t, op, c, counts[key])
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
			if op.refusal() == "" && policy == "pass" {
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
				checkMatrixResult(t, c, map[bool]string{true: op.refusal()}[policy == "block"], counts[c.Name].Load(), resp.StatusCode, string(body))
			})
		}
	}
}
