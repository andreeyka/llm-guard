package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/andreeyka/llm-guard/console/alerts"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/policyctl/policyctltest"
	"gopkg.in/yaml.v3"
	"io"
	"llm-guard/internal/access"
	"llm-guard/internal/config"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// ruleSetsConfig is the data_dir and rulesets section of a test
// configuration: the reference catalog as local rule-sets.
func ruleSetsConfig(t *testing.T, dir string) string {
	t.Helper()
	subs, err := policyctltest.WriteBuiltin(filepath.Join(dir, "rulesets-src"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := yaml.Marshal(map[string]any{"data_dir": filepath.Join(dir, "data"), "rulesets": subs})
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func freeAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skipf("loopback unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// A console edit (a custom rule saved through the L portal) reaches the
// running proxy at once and keeps an existing server-side conversation.
func TestCLIPolicyEditRetainsHistory(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skipf("loopback unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	listener.Close()
	admin := freeAddress(t)
	dir := t.TempDir()
	file := filepath.Join(dir, "config.yaml")
	cfg := fmt.Sprintf("listen: %s\nca_dir: %s\ntrusted_client: local\n", addr, filepath.Join(dir, "ca"))
	cfg += fmt.Sprintf("journal: {dir: %s}\nadmin: {listen: %q}\n", filepath.Join(dir, "journal"), admin)
	cfg += ruleSetsConfig(t, dir)
	if err := os.WriteFile(file, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LLM_GUARD_PROJECT_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("LLM_GUARD_ADMIN_KEY", testAdminKey)

	received := make(chan string, 1)
	var originalMarker atomic.Value
	var seq atomic.Uint64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Input    string `json:"input"`
			Previous string `json:"previous_response_id"`
		}
		if e := json.NewDecoder(r.Body).Decode(&request); e != nil {
			t.Error(e)
			return
		}
		received <- request.Input
		id := fmt.Sprintf("B%d", seq.Add(1))
		if request.Previous == "" {
			originalMarker.Store(request.Input)
			id = "A"
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":%q,"status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":%q}]}]}`, id, originalMarker.Load())
	}))
	defer upstream.Close()
	done := make(chan error, 1)
	go func() { done <- run(file) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		select {
		case e := <-done:
			t.Fatalf("startup: %v", e)
		default:
		}
		c, e := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if e == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("startup timeout", e)
		}
		time.Sleep(10 * time.Millisecond)
	}
	defer func() {
		if e := syscall.Kill(os.Getpid(), syscall.SIGTERM); e != nil {
			t.Error(e)
			return
		}
		select {
		case e := <-done:
			if e != nil {
				t.Error(e)
			}
		case <-time.After(5 * time.Second):
			t.Error("shutdown timeout")
		}
	}()
	u, _ := url.Parse("http://" + addr)
	tr := &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: 5 * time.Second}
	post := func(body string) string {
		t.Helper()
		// History is bound to the provider credential; without one a
		// continuation is refused (backend_required).
		req, e := http.NewRequest(http.MethodPost, upstream.URL+"/v1/responses", strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer cli-test")
		res, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		b, e := io.ReadAll(res.Body)
		if e != nil || !strings.Contains(string(b), "ada@lab.test") {
			t.Fatalf("response: %s %v", b, e)
		}
		return <-received
	}
	if sent := post(`{"input":"ada@lab.test"}`); !strings.HasPrefix(sent, "[dlp:login:") {
		t.Fatal("email reached upstream", sent)
	}
	rule := `{"schema":1,"instance_id":"local","expected_revision":1,"note":{"reason":"test"},"rule":{"id":"lab_ticket","category":"PII","action":"enforce",` +
		`"recipe":{"kind":"token_prefix","entity_type":"asset_id","token_prefix":{"prefixes":["TICKET"],"charset":"digits","min_len":1}}}}`
	edit, e := http.NewRequest(http.MethodPut, "http://"+admin+"/api/custom-rule", strings.NewReader(rule))
	if e != nil {
		t.Fatal(e)
	}
	edit.Header.Set("Content-Type", "application/json")
	edit.Header.Set("Authorization", "Bearer "+testAdminKey)
	res, e := http.DefaultClient.Do(edit)
	if e != nil {
		t.Fatal(e)
	}
	answer, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(answer), `"revision":2`) {
		t.Fatalf("console edit: %d %s", res.StatusCode, answer)
	}
	deadline = time.Now().Add(5 * time.Second)
	for {
		sent := post(`{"previous_response_id":"A","input":"TICKET42"}`)
		if strings.HasPrefix(sent, "[dlp:asset_id:") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("new rule never became active", sent)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Without the journal no database is created and no viewer port is opened.
func TestCLIWithoutJournal(t *testing.T) {
	free := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			t.Skipf("loopback unavailable: %v", err)
		}
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().String()
	}
	addr, admin := free(), free()
	dir := t.TempDir()
	journalDir := filepath.Join(dir, "journal")
	file := filepath.Join(dir, "config.yaml")
	cfg := fmt.Sprintf("listen: %s\nca_dir: %s\ntrusted_client: local\njournal: {enabled: false, dir: %s}\nadmin: {listen: %q}\n",
		addr, filepath.Join(dir, "ca"), journalDir, admin) + ruleSetsConfig(t, dir)
	if err := os.WriteFile(file, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LLM_GUARD_PROJECT_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	done := make(chan error, 1)
	go func() { done <- run(file) }()
	for deadline := time.Now().Add(10 * time.Second); ; {
		select {
		case e := <-done:
			t.Fatalf("startup: %v", e)
		default:
		}
		if c, e := net.DialTimeout("tcp", addr, 100*time.Millisecond); e == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("startup timeout")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if c, e := net.DialTimeout("tcp", admin, 200*time.Millisecond); e == nil {
		c.Close()
		t.Error("viewer port opened with the journal disabled")
	}
	if _, e := os.Stat(journalDir); !errors.Is(e, os.ErrNotExist) {
		t.Error("journal directory created with the journal disabled", e)
	}
	if e := syscall.Kill(os.Getpid(), syscall.SIGTERM); e != nil {
		t.Fatal(e)
	}
	select {
	case e := <-done:
		if e != nil {
			t.Error(e)
		}
	case <-time.After(5 * time.Second):
		t.Error("shutdown timeout")
	}
}

func TestCADownload(t *testing.T) {
	file := filepath.Join(t.TempDir(), "mitmproxy-ca-cert.pem")
	if err := os.WriteFile(file, []byte("-----BEGIN CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := withCADownload(http.NotFoundHandler(), file)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/ca.pem", nil))
	if w.Code != 200 || !strings.HasPrefix(w.Body.String(), "-----BEGIN CERTIFICATE") {
		t.Fatal(w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/status?schema=1&instance_id=local", nil))
	if w.Code != 404 {
		t.Fatal("other paths must reach the viewer", w.Code)
	}
}

// Model L requires the console key on loopback too: the local proxy build
// (no tls section) must not serve the journal anonymously.
func TestLocalConsoleRequiresKey(t *testing.T) {
	t.Setenv("LLM_GUARD_ADMIN_KEY", "")
	project := make([]byte, 32)
	copy(project, []byte{1, 2, 3})
	keyPath := filepath.Join(t.TempDir(), "console.key")
	var printed strings.Builder
	key, err := consoleKey(nil, project, keyPath, &printed)
	if err != nil {
		t.Fatal(err)
	}
	shown := strings.TrimSpace(printed.String()[strings.LastIndex(printed.String(), " ")+1:])
	if !key.Match(shown) {
		t.Fatal("the printed key does not open the console")
	}
	printed.Reset()
	again, _ := consoleKey(nil, project, keyPath, &printed)
	if printed.Len() != 0 {
		t.Fatal("key printed on restart")
	}
	if !again.Equal(key) {
		t.Fatal("derived console key changes across restarts")
	}
	if key.Equal(access.KeyFromBytes(project)) {
		t.Fatal("console key equals the project key")
	}
	t.Setenv("LLM_GUARD_ADMIN_KEY", testAdminKey)
	admin, _ := access.ParseKey("LLM_GUARD_ADMIN_KEY", testAdminKey)
	if k, _ := consoleKey(&admin, project, keyPath, io.Discard); !k.Match(testAdminKey) {
		t.Fatal("LLM_GUARD_ADMIN_KEY is not used in local mode")
	}

	dir := t.TempDir()
	cfg, err := config.Read(strings.NewReader(ruleSetsConfig(t, dir)))
	if err != nil {
		t.Fatal(err)
	}
	store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	writer := journal.NewWriter(store, true, true)
	defer writer.Close()
	catalog, err := loadEndpoints(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctl, err := openPolicy(t.Context(), cfg, catalog)
	if err != nil {
		t.Fatal(err)
	}
	defer ctl.Close()
	h, err := consolePortal(cfg, nil, key, consoleParts{store: store, writer: writer, policy: ctl, detector: alerts.New(alerts.DefaultConfig(), time.Now)})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/status", "/api/flows", "/api/rules", "/api/policy"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = "127.0.0.1:50000"
		h.ServeHTTP(w, r)
		if w.Code != 401 {
			t.Fatalf("anonymous loopback %s: %d", path, w.Code)
		}
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/status?schema=1&instance_id=local", nil)
	r.Header.Set("Authorization", "Bearer "+shown)
	h.ServeHTTP(w, r)
	// Status names both revisions: the policy store one mutations compare
	// and the engine policy one journal flows record.
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"schema":1`) || !strings.Contains(w.Body.String(), `"policy_revision":1`) ||
		!strings.Contains(w.Body.String(), `"compiled_revision":"`+string(ctl.Current().DefaultPolicy.Revision())+`"`) ||
		!strings.Contains(w.Body.String(), `"host_kind":"mitmproxy"`) || !strings.Contains(w.Body.String(), `"rule_control":true`) {
		t.Fatal(w.Code, w.Body.String())
	}
	for _, path := range []string{"/api/v1/status", "/api/v1/flows"} {
		w = httptest.NewRecorder()
		r = httptest.NewRequest("GET", path, nil)
		r.Header.Set("Authorization", "Bearer "+shown)
		h.ServeHTTP(w, r)
		if w.Code != 404 {
			t.Fatalf("legacy %s answered %d", path, w.Code)
		}
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 200 {
		t.Fatal("sign-in screen must stay public:", w.Code)
	}
}

func TestRandomConsoleKeyPersistsWithoutRepeatedDisclosure(t *testing.T) {
	t.Setenv("LLM_GUARD_ADMIN_KEY", "")
	path := filepath.Join(t.TempDir(), "console.key")
	var out strings.Builder
	first, err := consoleKey(nil, nil, path, &out)
	if err != nil || out.Len() == 0 {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	out.Reset()
	second, err := consoleKey(nil, nil, path, &out)
	if err != nil || !first.Equal(second) || out.Len() != 0 {
		t.Fatal("random key changed or disclosed", err)
	}
}
