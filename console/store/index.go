package store

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"

	"github.com/andreeyka/llm-guard/engine"
)

func derive(key []byte, domain string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte("llm-guard/state/" + domain))
	return h.Sum(nil)
}
func namespace(scope engine.Scope) string {
	var b bytes.Buffer
	for _, v := range []string{scope.Tenant, scope.Client, scope.Backend} {
		putString(&b, v)
	}
	return b.String()
}
func parseNamespace(b []byte) (engine.Scope, error) {
	var scope engine.Scope
	off := 0
	for _, v := range []*string{&scope.Tenant, &scope.Client, &scope.Backend} {
		if len(b)-off < 4 {
			return scope, ErrCorrupt
		}
		n := binary.BigEndian.Uint32(b[off : off+4])
		off += 4
		if n > 1024 || int(n) > len(b)-off {
			return scope, ErrCorrupt
		}
		*v = string(b[off : off+int(n)])
		off += int(n)
	}
	if off != len(b) || valid(scope) != nil {
		return scope, ErrCorrupt
	}
	return scope, nil
}
func (s *Store) index(domain string, parts ...string) string {
	var b bytes.Buffer
	b.WriteString(domain)
	for _, v := range parts {
		putString(&b, v)
	}
	return hex.EncodeToString(derive(s.indexKey, b.String()))
}
func (s *Store) scopeKey(scope engine.Scope) string { return s.index("scope", namespace(scope)) }
func (s *Store) chainKey(scope engine.Scope, id string) string {
	return s.index("chain", s.scopeKey(scope), id)
}
func (s *Store) responseKey(scope engine.Scope, id string) string {
	return s.index("response", s.scopeKey(scope), id)
}

func (s *Store) ensureScope(ctx context.Context, tx *sql.Tx, scope engine.Scope) error {
	ns := s.scopeKey(scope)
	var exists bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM state_scopes WHERE scope=?)", ns).Scan(&exists); err != nil {
		return databaseError(ctx, err)
	}
	if exists {
		return nil
	}
	a, err := aead(StorageKey{ID: "scope", Bytes: s.metadataKey})
	if err != nil {
		return err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return ErrStorage
	}
	body := a.Seal(nonce, nonce, []byte(namespace(scope)), []byte("scope-envelope-v2:"+ns))
	_, err = tx.ExecContext(ctx, "INSERT INTO state_scopes(scope,body) VALUES(?,?)", ns, body)
	return databaseError(ctx, err)
}
func (s *Store) scopeFromEnvelope(ns string, body []byte) (engine.Scope, error) {
	if len(ns) != 64 || len(body) < 28 || len(body) > 3112 {
		return engine.Scope{}, ErrCorrupt
	}
	a, err := aead(StorageKey{ID: "scope", Bytes: s.metadataKey})
	if err != nil {
		return engine.Scope{}, err
	}
	cleartext, err := a.Open(nil, body[:12], body[12:], []byte("scope-envelope-v2:"+ns))
	if err != nil {
		return engine.Scope{}, ErrCorrupt
	}
	defer clear(cleartext)
	scope, err := parseNamespace(cleartext)
	if err != nil || s.scopeKey(scope) != ns {
		return engine.Scope{}, ErrCorrupt
	}
	return scope, nil
}
