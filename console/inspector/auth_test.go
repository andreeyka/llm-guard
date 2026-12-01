package inspector

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/journal"
)

const (
	sessionPath = "/api/v1/session"
	consoleKey  = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	otherKey    = "ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
)

type authFixture struct {
	t       *testing.T
	handler http.Handler
	now     time.Time
}

func newAuthFixture(t *testing.T) *authFixture {
	key := hexKey(consoleKey)
	f := &authFixture{t: t, now: time.Unix(1_800_000_000, 0)}
	store := fixtureStore{journal.Record{ID: "flow1", Path: "/v1/responses"}}
	inner := legacyHandler(store, func() Status { return Status{ConsoleAuth: true} })
	f.handler = RequireKey(inner, key, func() time.Time { return f.now })
	return f
}

func (f *authFixture) do(method, target, body string, header map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://console.example:9443"+target, strings.NewReader(body))
	r.Host = "console.example:9443"
	for k, v := range header {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w
}

func (f *authFixture) signIn(key string) *httptest.ResponseRecorder {
	return f.do(http.MethodPost, sessionPath, `{"key":"`+key+`"}`, map[string]string{"Content-Type": "application/json", "Sec-Fetch-Site": "same-origin"})
}

func TestConsoleRequiresKeyExceptStaticFiles(t *testing.T) {
	f := newAuthFixture(t)
	for _, path := range []string{"/", "/app.js", "/login.js", "/style.css", "/vendor/preact-htm.js", "/favicon.svg"} {
		if w := f.do(http.MethodGet, path, "", nil); w.Code != 200 {
			t.Errorf("static %s: %d", path, w.Code)
		}
	}
	for _, path := range []string{"/api/v1/status", "/api/v1/flows", "/api/v1/flows/flow1", "/api/v1/rules", "/api/v1/missing", "/api/", "/missing.js", "/vendor", "/api/v1/status?key=" + consoleKey} {
		w := f.do(http.MethodGet, path, "", nil)
		if w.Code != 401 || w.Header().Get("WWW-Authenticate") == "" || strings.Contains(w.Body.String(), "flow1") {
			t.Errorf("%s without key: %d %q", path, w.Code, w.Body.String())
		}
	}
	if w := f.do(http.MethodPost, "/", "", nil); w.Code != 401 {
		t.Errorf("POST / without key: %d", w.Code)
	}
	if w := f.do(http.MethodGet, "/", "", nil); w.Header().Get("Strict-Transport-Security") == "" {
		t.Error("missing HSTS")
	}
}

func TestConsoleBearer(t *testing.T) {
	f := newAuthFixture(t)
	if w := f.do(http.MethodGet, "/api/v1/status", "", map[string]string{"Authorization": "Bearer " + consoleKey}); w.Code != 200 || !strings.Contains(w.Body.String(), `"console_auth":true`) {
		t.Fatalf("bearer: %d %s", w.Code, w.Body.String())
	}
	for _, h := range []string{"Bearer " + otherKey, "Basic " + consoleKey, "Bearer"} {
		if w := f.do(http.MethodGet, "/api/v1/status", "", map[string]string{"Authorization": h}); w.Code != 401 {
			t.Fatalf("%q: %d", h, w.Code)
		}
	}
}

func TestConsoleSession(t *testing.T) {
	f := newAuthFixture(t)
	if w := f.signIn(otherKey); w.Code != 401 || len(w.Result().Cookies()) != 0 {
		t.Fatalf("wrong key: %d", w.Code)
	}
	w := f.signIn(consoleKey)
	cookies := w.Result().Cookies()
	if w.Code != 204 || len(cookies) != 1 {
		t.Fatalf("sign-in: %d %v", w.Code, cookies)
	}
	c := cookies[0]
	if c.Name != "__Host-llmguard" || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.MaxAge != 7*24*3600 || c.Domain != "" {
		t.Fatalf("cookie attributes: %+v", c)
	}
	if strings.Contains(c.Value, consoleKey) {
		t.Fatal("cookie carries the key")
	}
	withCookie := func(value string) int {
		return f.do(http.MethodGet, "/api/v1/flows", "", map[string]string{"Cookie": c.Name + "=" + value}).Code
	}
	if code := withCookie(c.Value); code != 200 {
		t.Fatalf("cookie: %d", code)
	}
	exp, sig, _ := strings.Cut(c.Value, ".")
	for _, forged := range []string{"", exp, exp + ".", exp + "." + sig[:len(sig)-1], "9999999999." + sig, exp + "x." + sig} {
		if code := withCookie(forged); code != 401 {
			t.Fatalf("forged %q: %d", forged, code)
		}
	}
	f.now = f.now.Add(7*24*time.Hour + time.Second)
	if code := withCookie(c.Value); code != 401 {
		t.Fatalf("expired cookie: %d", code)
	}
	w = f.do(http.MethodDelete, sessionPath, "", map[string]string{"Sec-Fetch-Site": "same-origin"})
	if out := w.Result().Cookies(); w.Code != 204 || len(out) != 1 || out[0].MaxAge >= 0 {
		t.Fatalf("sign-out: %d %v", w.Code, out)
	}
}

func TestConsoleSessionRejectsCrossSiteAndMalformedRequests(t *testing.T) {
	f := newAuthFixture(t)
	body := `{"key":"` + consoleKey + `"}`
	cases := []struct {
		method string
		header map[string]string
		body   string
		code   int
	}{
		{http.MethodPost, map[string]string{"Content-Type": "application/json", "Sec-Fetch-Site": "cross-site"}, body, 403},
		{http.MethodPost, map[string]string{"Content-Type": "application/json", "Sec-Fetch-Site": "same-site"}, body, 403},
		{http.MethodPost, map[string]string{"Content-Type": "application/json", "Origin": "https://evil.example"}, body, 403},
		{http.MethodPost, map[string]string{"Content-Type": "text/plain", "Sec-Fetch-Site": "same-origin"}, body, 415},
		{http.MethodPost, map[string]string{"Content-Type": "application/json"}, `{"key":` + strings.Repeat(" ", 5000) + `"x"}`, 400},
		{http.MethodDelete, map[string]string{"Sec-Fetch-Site": "cross-site"}, "", 403},
		{http.MethodGet, nil, "", 401},
	}
	for _, c := range cases {
		w := f.do(c.method, sessionPath, c.body, c.header)
		if w.Code != c.code || len(w.Result().Cookies()) != 0 {
			t.Errorf("%s %v: %d", c.method, c.header, w.Code)
		}
	}
	ok := f.do(http.MethodPost, sessionPath, body, map[string]string{"Content-Type": "application/json; charset=utf-8", "Origin": "https://console.example:9443"})
	if ok.Code != 204 {
		t.Fatalf("same-origin by Origin: %d", ok.Code)
	}
	if curl := f.do(http.MethodPost, sessionPath, body, map[string]string{"Content-Type": "application/json"}); curl.Code != 204 {
		t.Fatalf("non-browser client: %d", curl.Code)
	}
}

// hexKey is the test credential: the host's access.Key compares the decoded
// bytes by digest, which equal hex strings model exactly.
type hexKey string

func (k hexKey) Match(presented string) bool {
	return subtle.ConstantTimeCompare([]byte(k), []byte(strings.ToLower(presented))) == 1
}

func (k hexKey) Derive(label string) []byte {
	m := hmac.New(sha256.New, []byte(k))
	m.Write([]byte(label))
	return m.Sum(nil)
}

func TestRequireKeyHSTSOnlyOverTLS(t *testing.T) {
	f := newAuthFixture(t)
	for _, scheme := range []string{"http", "https"} {
		r := httptest.NewRequest("GET", scheme+"://console.example/", nil)
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, r)
		if got := w.Header().Get("Strict-Transport-Security") != ""; got != (scheme == "https") {
			t.Fatalf("%s HSTS=%v", scheme, got)
		}
	}
}

func TestConsoleBearerRateLimitedBeforeMatch(t *testing.T) {
	f := newAuthFixture(t)
	for i := 0; i < 10; i++ {
		if w := f.do("GET", "/api/v1/status", "", map[string]string{"Authorization": "Bearer wrong"}); w.Code != 401 {
			t.Fatal(w.Code)
		}
	}
	w := f.do("GET", "/api/v1/status", "", map[string]string{"Authorization": "Bearer " + consoleKey})
	if w.Code != 429 || w.Header().Get("Retry-After") != "60" {
		t.Fatal(w.Code, w.Header())
	}
	f.now = f.now.Add(time.Minute)
	if w = f.do("GET", "/api/v1/status", "", map[string]string{"Authorization": "Bearer " + consoleKey}); w.Code != 200 {
		t.Fatal(w.Code)
	}
}
