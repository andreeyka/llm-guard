package inspector

import (
	"github.com/andreeyka/llm-guard/console"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestOriginChecksSchemeAndBothHeaders(t *testing.T) {
	for _, origin := range []string{"http://console.test", "https://evil.test", "null", "https://console.test/path"} {
		r := httptest.NewRequest("POST", "https://console.test/api/v1/session", nil)
		r.Header.Set("Origin", origin)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		if sameOrigin(r) {
			t.Errorf("accepted %s", origin)
		}
	}
}

func TestCookieMutationRequiresBoundCSRFToken(t *testing.T) {
	h := &Handler{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }), transport: DefaultTransport()}
	auth := RequireKey(h, hexKey(consoleKey), time.Now, console.SessionPolicy{})
	login := httptest.NewRequest("POST", "https://console.test/api/v1/session", strings.NewReader(`{"key":"`+consoleKey+`"}`))
	login.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	auth.ServeHTTP(w, login)
	if w.Code != 204 {
		t.Fatal(w.Code)
	}
	cookie := w.Result().Cookies()[0]
	token := w.Header().Get("X-CSRF-Token")
	for _, tc := range []struct {
		token, origin string
		want          int
	}{
		{"", "https://console.test", 403}, {"wrong", "https://console.test", 403},
		{token, "https://console.test", 204}, {token, "https://evil.test", 403},
	} {
		r := httptest.NewRequest("POST", "https://console.test/api/v1/rule-reload", nil)
		r.AddCookie(cookie)
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("X-CSRF-Token", tc.token)
		out := httptest.NewRecorder()
		auth.ServeHTTP(out, r)
		if out.Code != tc.want {
			t.Fatalf("cookie mutation: got %d want %d", out.Code, tc.want)
		}
	}
}
