package inspector

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"github.com/andreeyka/llm-guard/console"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const sessionCookie = "__Host-llmguard"

// KeySubject is the audited subject of changes made with the console key.
const KeySubject = "console-key"

// RequireKey puts the console behind key: model L of the console contract.
// The viewer's assets stay public so the browser can draw the sign-in screen;
// they hold no journal data. Everything else needs a session cookie from
// POST {base}session or an Authorization: Bearer header. Loopback clients get
// no exemption. A session lasts policy.LocalTTL, by default 30 days.
func RequireKey(h *Handler, key Key, now func() time.Time, policy console.SessionPolicy) http.Handler {
	ttl := policy.LocalTTL
	if ttl <= 0 {
		ttl = console.DefaultLocalSessionTTL
	}
	a := consoleAuth{key: key, mac: key.Derive("llm-guard/console-cookie/v1"), now: now, ttl: ttl}
	session := h.Transport().BasePath + "session"
	// The console key is one shared administrator credential: it vouches for
	// "the holder of the console key", with every scope of the L console.
	principal := console.Principal{Subject: KeySubject, Model: console.ModelL, InstanceID: cmp.Or(h.Transport().InstanceID, "local"),
		Scopes: []console.Scope{console.ScopeRead, console.ScopeReveal, console.ScopeEdit, console.ScopePromote}}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Cache-Control", "no-store")
		switch {
		case r.URL.Path == session:
			a.session(w, r)
		case a.authorized(r):
			if r.Header.Get("Authorization") == "" && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
				cookie, err := r.Cookie(sessionCookie)
				if err != nil || !sameOrigin(r) || !hmac.Equal([]byte(r.Header.Get("X-CSRF-Token")), []byte(a.csrf(cookie.Value))) {
					http.Error(w, "invalid CSRF proof", http.StatusForbidden)
					return
				}
			}
			ctx, err := console.WithPrincipal(r.Context(), principal)
			if err != nil {
				unauthorized(w)
				return
			}
			h.ServeHTTP(w, r.WithContext(ctx))
		case h.Public(r):
			h.ServeHTTP(w, r)
		default:
			unauthorized(w)
		}
	})
}

// Key is the console credential held by the host. It never leaves the host:
// the console only compares presented values and derives a cookie MAC from it.
// access.Key in the proxy implements it.
type Key interface {
	Match(presented string) bool
	Derive(label string) []byte
}

type consoleAuth struct {
	key Key
	mac []byte
	now func() time.Time
	ttl time.Duration
}

func (a consoleAuth) authorized(r *http.Request) bool {
	if h := r.Header.Get("Authorization"); h != "" {
		scheme, token, _ := strings.Cut(h, " ")
		if strings.EqualFold(scheme, "Bearer") && a.key.Match(strings.TrimSpace(token)) {
			return true
		}
		slog.Warn("console authentication failed", "remote", r.RemoteAddr)
		return false
	}
	c, err := r.Cookie(sessionCookie)
	return err == nil && a.validCookie(c.Value)
}

func (a consoleAuth) sign(expires int64) string {
	m := hmac.New(sha256.New, a.mac)
	m.Write([]byte(strconv.FormatInt(expires, 10)))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// Bind the CSRF proof to this cookie with a separate HMAC domain. The proof
// is returned only to the login caller, never persisted by the shared UI.
func (a consoleAuth) csrf(cookie string) string {
	m := hmac.New(sha256.New, a.mac)
	m.Write([]byte("csrf\x00" + cookie))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (a consoleAuth) validCookie(value string) bool {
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
func (a consoleAuth) session(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !sameOrigin(r) {
		http.Error(w, "cross-origin request", http.StatusForbidden)
		return
	}
	cookie := &http.Cookie{Name: sessionCookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if r.Method == http.MethodDelete {
		cookie.MaxAge = -1
		http.SetCookie(w, cookie)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || typ != "application/json" {
		http.Error(w, "expected application/json", http.StatusUnsupportedMediaType)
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
		slog.Warn("console sign-in failed", "remote", r.RemoteAddr)
		unauthorized(w)
		return
	}
	expires := a.now().Add(a.ttl).Unix()
	cookie.Value = strconv.FormatInt(expires, 10) + "." + a.sign(expires)
	cookie.MaxAge = int(a.ttl / time.Second)
	http.SetCookie(w, cookie)
	w.Header().Set("X-CSRF-Token", a.csrf(cookie.Value))
	w.WriteHeader(http.StatusNoContent)
}

// sameOrigin rejects browser requests sent from another site. Clients that
// send neither header, such as curl, cannot carry a victim's cookie anyway.
func sameOrigin(r *http.Request) bool {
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
