package inspector

import (
	"cmp"
	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/localauth"
	"net/http"
	"time"
)

type Key = localauth.Key

func sameOrigin(r *http.Request) bool { return localauth.SameOrigin(r) }

// KeySubject is the audited subject of changes made with the console key.
const KeySubject = "console-key"

// RequireKey puts the console behind key: model L of the console contract.
// The viewer's assets stay public so the browser can draw the sign-in screen;
// they hold no journal data. Everything else needs a session cookie from
// POST {base}session or an Authorization: Bearer header. Loopback clients get
// no exemption. Cookies expire after seven days and are revoked on logout.
func RequireKey(h *Handler, key Key, now func() time.Time) http.Handler {
	a := localauth.New(key, now)
	session := h.Transport().BasePath + "session"
	// The console key is one shared administrator credential: it vouches for
	// "the holder of the console key", with every scope of the L console.
	principal := console.Principal{Subject: KeySubject, Model: console.ModelL, InstanceID: cmp.Or(h.Transport().InstanceID, "local"),
		Scopes: []console.Scope{console.ScopeRead, console.ScopeReveal, console.ScopeEdit, console.ScopePromote}}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path != session && r.Header.Get("Authorization") != "" {
			if retry, blocked := a.Blocked(r); blocked {
				w.Header().Set("Retry-After", localauth.RetryAfter(retry))
				http.Error(w, "authentication rate limited", http.StatusTooManyRequests)
				return
			}
		}
		switch {
		case r.URL.Path == session:
			a.ServeHTTP(w, r)
		case a.Authorized(r):
			if !a.CheckCSRF(r) {
				http.Error(w, "invalid CSRF proof", http.StatusForbidden)
				return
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

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="llm-guard"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.Error(w, "authentication required", http.StatusUnauthorized)
}
