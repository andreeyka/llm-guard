package guard

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strings"

	"github.com/andreeyka/llm-guard/console/endpoints"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
)

// untrustedClient names the client of a proxy without trusted_client. Its
// exchanges have no history: continuity needs a client the operator vouches for.
const untrustedClient = "untrusted"

// scope is the trusted history namespace of a request, taken from HTTP only:
// the configured tenant and client, and a backend that binds the format, the
// provider origin and the credential the provider receives. Rotating the
// marker key changes none of the three.
func (a *Addon) scope(r *proxy.Request, format engine.Format, catalog *endpoints.Catalog) engine.Scope {
	return engine.Scope{Tenant: a.cfg.State.Tenant, Client: cmp.Or(a.cfg.TrustedClient, untrustedClient), Backend: backend(r, format, catalog)}
}

// backend is a stable, non-secret identifier of the provider namespace: a
// SHA-256 over length-prefixed fields of every credential source the
// endpoint registry's credentials policy names (headers, query keys, URL
// userinfo), so two credentials never share response IDs. A request without
// a credential, or with an ambiguous one, has no backend: the engine then
// refuses any continuation (backend_required), publishes no history and
// caches nothing for it. The store keeps the backend only inside its
// encrypted scope envelope and keyed indexes.
func backend(r *proxy.Request, format engine.Format, catalog *endpoints.Catalog) string {
	parts, state := catalog.Credential(r.URL, r.Header)
	if state != endpoints.CredentialPresent {
		return ""
	}
	h := sha256.New()
	add := func(s string) {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(len(s)))
		h.Write(b[:])
		h.Write([]byte(s))
	}
	add("llm-guard/backend/v2")
	add(string(format))
	add(strings.ToLower(r.URL.Scheme + "://" + r.URL.Host))
	for _, p := range parts {
		add(p)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// markerKey is the project marker key as the engine's key provider. Its ID
// names the key epoch for cache isolation without revealing the key.
type markerKey []byte

func (k markerKey) Current(context.Context, engine.Scope) (engine.KeyMaterial, error) {
	m := hmac.New(sha256.New, k)
	m.Write([]byte("llm-guard/marker-key-id/v1"))
	return engine.KeyMaterial{ID: "project:" + hex.EncodeToString(m.Sum(nil)[:8]), Bytes: bytes.Clone(k)}, nil
}
