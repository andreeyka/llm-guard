package localauth

import (
	"crypto/sha256"
	"github.com/andreeyka/llm-guard/console"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type testKey string

func (k testKey) Match(s string) bool    { return string(k) == s }
func (k testKey) Derive(s string) []byte { h := sha256.Sum256([]byte(string(k) + s)); return h[:] }
func TestCookieRestoreExpiryAndCSRF(t *testing.T) {
	now := time.Now()
	a := New(testKey("secret"), func() time.Time { return now }, console.SessionPolicy{})
	r := httptest.NewRequest("POST", "https://local.test/api/session", strings.NewReader(`{"key":"secret"}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	if w.Code != 204 {
		t.Fatal(w.Code)
	}
	c := w.Result().Cookies()[0]
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.MaxAge != 30*24*60*60 {
		t.Fatal(c)
	}
	r = httptest.NewRequest("GET", "https://local.test/api/session", nil)
	r.AddCookie(c)
	w = httptest.NewRecorder()
	a.ServeHTTP(w, r)
	proof := w.Header().Get("X-CSRF-Token")
	if w.Code != 204 || proof == "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w)
	}
	r.Method = "PUT"
	if !a.Authorized(r) || a.CheckCSRF(r) {
		t.Fatal("cookie mutation without CSRF")
	}
	r.Header.Set("X-CSRF-Token", proof)
	if !a.CheckCSRF(r) {
		t.Fatal("valid proof refused")
	}
	r.Header.Set("Origin", "https://evil.test")
	if a.CheckCSRF(r) {
		t.Fatal("cross-origin proof accepted")
	}
	r.Method = "GET"
	w = httptest.NewRecorder()
	a.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("cross-origin restore", w.Code)
	}
	r.Header.Del("Origin")
	now = now.Add(30*24*time.Hour + time.Second)
	if a.Authorized(r) {
		t.Fatal("expired cookie")
	}
}
