package inspector

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io/fs"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	sessionCookie   = "__Host-llmguard"
	sessionPath     = "/api/v1/session"
	sessionLifetime = 30 * 24 * time.Hour
)

// RequireKey puts the console behind key. The viewer's static files stay
// public so the browser can draw the sign-in screen; they hold no journal data.
// Everything else needs a session cookie from POST /api/v1/session or an
// Authorization: Bearer header. Loopback clients get no exemption.
func RequireKey(next http.Handler, key Key, now func() time.Time) http.Handler {
	assets, err := fs.Sub(webFiles, "web")
	if err != nil {
		panic(err)
	}
	a := consoleAuth{key: key, mac: key.Derive("llm-guard/console-cookie/v1"), now: now}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		switch {
		case r.URL.Path == sessionPath:
			a.session(w, r)
		case a.authorized(r) || publicAsset(assets, r):
			next.ServeHTTP(w, r)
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
}

func publicAsset(assets fs.FS, r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	name := strings.TrimPrefix(r.URL.Path, "/")
	if name == "" {
		return true
	}
	if strings.HasPrefix(name, "api/") || !fs.ValidPath(name) {
		return false
	}
	info, err := fs.Stat(assets, name)
	return err == nil && !info.IsDir()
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
	expires := a.now().Add(sessionLifetime).Unix()
	cookie.Value = strconv.FormatInt(expires, 10) + "." + a.sign(expires)
	cookie.MaxAge = int(sessionLifetime / time.Second)
	http.SetCookie(w, cookie)
	w.WriteHeader(http.StatusNoContent)
}

// sameOrigin rejects browser requests sent from another site. Clients that
// send neither header, such as curl, cannot carry a victim's cookie anyway.
func sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
		return site == "same-origin"
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		return err == nil && u.Host == r.Host
	}
	return true
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="llm-guard"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.Error(w, "authentication required", http.StatusUnauthorized)
}
