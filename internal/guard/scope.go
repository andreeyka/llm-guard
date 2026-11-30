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

	"github.com/andreeyka/llm-guard/engine"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
)

// untrustedClient names the client of a proxy without trusted_client. Its
// exchanges have no history: continuity needs a client the operator vouches for.
const untrustedClient = "untrusted"

// credentialHeaders carry the provider credential of a request.
var credentialHeaders = []string{"Authorization", "X-Api-Key", "Api-Key", "X-Goog-Api-Key", "OpenAI-Organization", "OpenAI-Project"}

// scope is the trusted history namespace of a request, taken from HTTP only:
// the configured tenant and client, and a backend that binds the format, the
// provider origin and the credential. Two credentials never share response
// IDs, and rotating the marker key changes none of the three.
func (a *Addon) scope(r *proxy.Request, format engine.Format) engine.Scope {
	return engine.Scope{Tenant: a.cfg.State.Tenant, Client: cmp.Or(a.cfg.TrustedClient, untrustedClient), Backend: backend(r, format)}
}

// backend is a stable, non-secret identifier of the provider namespace: a
// SHA-256 over length-prefixed fields, so credential headers stay distinct
// however unusual their values. The store keeps it only inside its encrypted
// scope envelope and keyed indexes.
func backend(r *proxy.Request, format engine.Format) string {
	h := sha256.New()
	writeSize := func(n int) {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(n))
		h.Write(b[:])
	}
	add := func(s string) { writeSize(len(s)); h.Write([]byte(s)) }
	add("llm-guard/backend/v1")
	add(string(format))
	add(strings.ToLower(r.URL.Scheme + "://" + r.URL.Host))
	for _, key := range credentialHeaders {
		values := r.Header.Values(key)
		add(key)
		writeSize(len(values))
		for _, v := range values {
			add(v)
		}
	}
	add(r.URL.Query().Get("key"))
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
