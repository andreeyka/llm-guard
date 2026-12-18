// Package localauth implements the shared model L browser session.
package localauth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CookieName is the name of the session cookie.
const CookieName = "__Host-llmguard"
const sessionTTL = 7 * 24 * time.Hour

// Key is the console credential held by the host. It never leaves the host:
// the console only compares presented values and derives a cookie MAC from it.
// access.Key in the proxy implements it.
type Key interface {
	Match(presented string) bool
	Derive(label string) []byte
}

// Sessions authenticates model L browser sessions with the host key: it
// serves sign-in and sign-out, verifies session cookies and bearer keys,
// checks CSRF proofs and rate-limits failed attempts. Signing out
// invalidates every issued cookie.
type Sessions struct {
	key      Key
	mac      []byte
	now      func() time.Time
	mu       sync.Mutex
	gen      [16]byte
	failures Failures
}

// Authorized reports whether r carries a valid bearer key in the
// Authorization header or, without that header, a valid unexpired session
// cookie. A wrong or rate-limited bearer key is rejected and counted as a
// failure.
func (a *Sessions) Authorized(r *http.Request) bool {
	if h := r.Header.Get("Authorization"); h != "" {
		if _, blocked := a.Blocked(r); blocked {
			return false
		}
		scheme, token, _ := strings.Cut(h, " ")
		if strings.EqualFold(scheme, "Bearer") && a.key.Match(strings.TrimSpace(token)) {
			return true
		}
		a.Fail(r, "console authentication failed")
		return false
	}
	c, err := r.Cookie(CookieName)
	return err == nil && a.validCookie(c.Value)
}

func (a *Sessions) sign(expires int64) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	m := hmac.New(sha256.New, a.mac)
	m.Write(a.gen[:])
	m.Write([]byte(strconv.FormatInt(expires, 10)))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// Bind the CSRF proof to this cookie with a separate HMAC domain. The proof
// is returned only to the login caller, never persisted by the shared UI.
func (a *Sessions) csrf(cookie string) string {
	m := hmac.New(sha256.New, a.mac)
	m.Write([]byte("csrf\x00" + cookie))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (a *Sessions) validCookie(value string) bool {
	exp, sig, ok := strings.Cut(value, ".")
	if !ok {
		return false
	}
	expires, err := strconv.ParseInt(exp, 10, 64)
	if err != nil || expires <= a.now().Unix() {
		return false
	}
	return hmac.Equal([]byte(sig), []byte(a.sign(expires)))
}

// session signs in with POST {"key": "..."} and signs out with DELETE.
func (a *Sessions) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost && r.Method != http.MethodDelete && r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !SameOrigin(r) {
		http.Error(w, "cross-origin request", http.StatusForbidden)
		return
	}
	if r.Method == http.MethodGet {
		c, err := r.Cookie(CookieName)
		if err != nil || !a.validCookie(c.Value) {
			unauthorized(w)
			return
		}
		w.Header().Set("X-CSRF-Token", a.csrf(c.Value))
		w.WriteHeader(http.StatusNoContent)
		return
	}
	cookie := &http.Cookie{Name: CookieName, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if r.Method == http.MethodDelete {
		if r.Header.Get("Authorization") != "" && a.rateLimited(w, r) {
			return
		}
		if a.Authorized(r) {
			if !a.CheckCSRF(r) {
				http.Error(w, "invalid CSRF proof", http.StatusForbidden)
				return
			}
			a.mu.Lock()
			if _, err := rand.Read(a.gen[:]); err != nil {
				panic(err)
			}
			a.mu.Unlock()
		}
		cookie.MaxAge = -1
		http.SetCookie(w, cookie)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || typ != "application/json" {
		http.Error(w, "expected application/json", http.StatusUnsupportedMediaType)
		return
	}
	if a.rateLimited(w, r) {
		return
	}
	var body struct {
		Key string `json:"key"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if !a.key.Match(strings.TrimSpace(body.Key)) {
		a.Fail(r, "console sign-in failed")
		unauthorized(w)
		return
	}
	expires := a.now().Add(sessionTTL).Unix()
	cookie.Value = strconv.FormatInt(expires, 10) + "." + a.sign(expires)
	cookie.MaxAge = int(sessionTTL / time.Second)
	http.SetCookie(w, cookie)
	w.Header().Set("X-CSRF-Token", a.csrf(cookie.Value))
	w.WriteHeader(http.StatusNoContent)
}

// SameOrigin rejects browser requests sent from another site. Clients that
// send neither header, such as curl, cannot carry a victim's cookie anyway.
func SameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
		if site != "same-origin" {
			return false
		}
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		return err == nil && u.Scheme == scheme && u.Host == r.Host && u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == ""
	}
	return true
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="llm-guard"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.Error(w, "authentication required", http.StatusUnauthorized)
}

// New binds cookies to this host credential and this session manager's lifetime.
func New(key Key, now func() time.Time) *Sessions {
	if now == nil {
		now = time.Now
	}
	a := &Sessions{key: key, mac: key.Derive("llm-guard/console-cookie/v2"), now: now, failures: Failures{now: now}}
	if _, err := rand.Read(a.gen[:]); err != nil {
		panic(err)
	}
	return a
}

// CheckCSRF applies only to cookie-authenticated mutations.
func (a *Sessions) CheckCSRF(r *http.Request) bool {
	if r.Header.Get("Authorization") != "" || r.Method == "GET" || r.Method == "HEAD" || r.Method == "OPTIONS" {
		return true
	}
	c, err := r.Cookie(CookieName)
	return err == nil && SameOrigin(r) && hmac.Equal([]byte(r.Header.Get("X-CSRF-Token")), []byte(a.csrf(c.Value)))
}
