package inspector

import (
	"encoding/json"
	"html"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/journal"
)

// The viewer and the API move together with the transport: the same files
// work under any same-origin mount, and nothing answers at the old paths.
func TestTransportMountsUnderConfiguredPaths(t *testing.T) {
	cfg := DefaultTransport()
	cfg.BasePath, cfg.AssetBasePath, cfg.InstanceID = "/guard/api/", "/guard/", "proxy-a"
	store := fixtureStore{journal.Record{ID: "flow1", Path: "/v1/responses"}}
	h := NewHandler(store, func() Status { return Status{} }, WithTransport(cfg))
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w
	}
	for _, path := range []string{"/guard/api/status", "/guard/api/flows", "/guard/api/flows/flow1", "/guard/", "/guard/app.js", "/guard/vendor/preact-htm.js", "/guard/favicon.svg"} {
		if w := get(path); w.Code != 200 {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	for _, path := range []string{"/api/v1/status", "/", "/app.js", "/guard/index.html", "/guard/vendor/", "/guard/missing.js", "/guard/api/"} {
		if w := get(path); w.Code != 404 {
			t.Errorf("%s answered %d outside the mount", path, w.Code)
		}
	}
	page := get("/guard/")
	if csp := page.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("CSP %q", csp)
	}
	m := regexp.MustCompile(`<meta name="llm-guard-transport" content="([^"]*)">`).FindStringSubmatch(page.Body.String())
	if m == nil {
		t.Fatal("no transport bootstrap in the page")
	}
	var got console.UITransportConfig
	if err := json.Unmarshal([]byte(html.UnescapeString(m[1])), &got); err != nil || got != cfg {
		t.Fatalf("bootstrap %+v, want %+v (%v)", got, cfg, err)
	}
	if strings.Contains(page.Body.String(), "<script>") {
		t.Fatal("inline script would need a CSP exception")
	}
	// The key protects the API at the moved session path too.
	key := hexKey(consoleKey)
	auth := RequireKey(h, key, time.Now, console.SessionPolicy{LocalTTL: time.Hour})
	w := httptest.NewRecorder()
	auth.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/guard/api/status", nil))
	if w.Code != 401 {
		t.Fatalf("API without key: %d", w.Code)
	}
	r := httptest.NewRequest(http.MethodPost, "/guard/api/session", strings.NewReader(`{"key":"`+consoleKey+`"}`))
	r.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	auth.ServeHTTP(w, r)
	if c := w.Result().Cookies(); w.Code != 204 || len(c) != 1 || c[0].MaxAge != 3600 {
		t.Fatalf("session: %d %+v", w.Code, c)
	}
}

// No viewer file may hardcode the API prefix or an absolute asset path:
// the transport decides both.
func TestViewerHasNoAbsoluteMountPaths(t *testing.T) {
	err := fs.WalkDir(webFiles, "web", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasPrefix(name, "web/vendor/") {
			return err
		}
		data, err := fs.ReadFile(webFiles, name)
		if err != nil {
			return err
		}
		for _, bad := range []string{"/api/v1", `src="/`, `href="/`, "fetch('/"} {
			if strings.Contains(string(data), bad) {
				t.Errorf("%s contains %q", name, bad)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestTransportValidation(t *testing.T) {
	for _, p := range []string{"", "api/", "/api", "//evil/", "/a/../b/", "/a/./", "/a?x/", "/a#/", "/a%2f/", "/a//b/"} {
		c := DefaultTransport()
		c.BasePath = p
		if c.Validate() == nil {
			t.Errorf("accepted base path %q", p)
		}
	}
	if err := DefaultTransport().Validate(); err != nil {
		t.Fatal(err)
	}
}
