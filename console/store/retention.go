package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"time"

	"github.com/andreeyka/llm-guard/engine"
)

// Chain metadata uses a separate AEAD domain, so an attacker cannot silently
// extend TTL or manufacture expiry by editing an indexed plaintext timestamp.
func chainAAD(scope engine.Scope, chain, epoch string, expires int64) []byte {
	var b bytes.Buffer
	b.WriteString("llm-guard/state/chain\x00")
	binary.Write(&b, binary.BigEndian, uint32(schemaVersion))
	for _, v := range []string{namespace(scope), chain, epoch} {
		putString(&b, v)
	}
	binary.Write(&b, binary.BigEndian, expires)
	return b.Bytes()
}
func (s *Store) chainProof(ctx context.Context, scope engine.Scope, chain string, expires int64) (string, []byte, error) {
	key, err := s.opts.Keys.Current(ctx, scope)
	if err != nil {
		return "", nil, ErrKeyUnavailable
	}
	a, err := aead(key)
	if err != nil {
		return "", nil, err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return "", nil, ErrStorage
	}
	return key.ID, a.Seal(nonce, nonce, nil, chainAAD(scope, chain, key.ID, expires)), nil
}
func (s *Store) verifyChain(ctx context.Context, scope engine.Scope, chain, epoch string, expires int64, proof []byte) error {
	if valid(scope, chain, epoch) != nil || len(proof) != 28 {
		return ErrCorrupt
	}
	key, err := s.opts.Keys.Lookup(ctx, scope, epoch)
	if err != nil || key.ID != epoch {
		return ErrKeyUnavailable
	}
	a, err := aead(key)
	if err != nil {
		return err
	}
	if _, err = a.Open(nil, proof[:a.NonceSize()], proof[a.NonceSize():], chainAAD(scope, chain, epoch, expires)); err != nil {
		return ErrCorrupt
	}
	return nil
}
func (s *Store) checkChain(ctx context.Context, tx *sql.Tx, scope engine.Scope, chain string) (int64, bool, error) {
	var expires int64
	var epoch string
	var proof []byte
	err := tx.QueryRowContext(ctx, "SELECT expires,CASE WHEN length(CAST(epoch AS BLOB))<=1024 THEN epoch ELSE NULL END,CASE WHEN length(proof)=28 THEN proof ELSE NULL END FROM state_chains WHERE scope=? AND chain=?", namespace(scope), chain).Scan(&expires, &epoch, &proof)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, databaseError(ctx, err)
	}
	if err = s.verifyChain(ctx, scope, chain, epoch, expires, proof); err != nil {
		return 0, false, err
	}
	return expires, true, nil
}
func parseNamespace(v string) (engine.Scope, error) {
	var scope engine.Scope
	if len(v) > 4200 {
		return scope, ErrCorrupt
	}
	b, err := base64.RawStdEncoding.DecodeString(v)
	if err != nil {
		return scope, ErrCorrupt
	}
	r := bytes.NewReader(b)
	for _, p := range []*string{&scope.Tenant, &scope.Client, &scope.Backend} {
		var n uint32
		if binary.Read(r, binary.BigEndian, &n) != nil || n > 1024 || uint64(n) > uint64(r.Len()) {
			return scope, ErrCorrupt
		}
		start := len(b) - r.Len()
		*p = string(b[start : start+int(n)])
		r.Seek(int64(n), 1)
	}
	if r.Len() != 0 || valid(scope) != nil || namespace(scope) != v {
		return scope, ErrCorrupt
	}
	return scope, nil
}
func (s *Store) prune(ctx context.Context, tx *sql.Tx, now time.Time) error {
	rows, err := tx.QueryContext(ctx, "SELECT CASE WHEN length(CAST(scope AS BLOB))<=4200 THEN scope ELSE NULL END,CASE WHEN length(CAST(chain AS BLOB))<=1024 THEN chain ELSE NULL END,expires,CASE WHEN length(CAST(epoch AS BLOB))<=1024 THEN epoch ELSE NULL END,CASE WHEN length(proof)=28 THEN proof ELSE NULL END FROM state_chains WHERE expires<=?", now.UnixNano())
	if err != nil {
		return databaseError(ctx, err)
	}
	for rows.Next() {
		var ns, chain, epoch string
		var expires int64
		var proof []byte
		if err = rows.Scan(&ns, &chain, &expires, &epoch, &proof); err != nil {
			rows.Close()
			return databaseError(ctx, err)
		}
		scope, e := parseNamespace(ns)
		if e == nil {
			e = s.verifyChain(ctx, scope, chain, epoch, expires, proof)
		}
		if e != nil {
			rows.Close()
			return e
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return databaseError(ctx, err)
	}
	_, err = tx.ExecContext(ctx, "DELETE FROM state_chains WHERE expires<=?", now.UnixNano())
	return databaseError(ctx, err)
}
