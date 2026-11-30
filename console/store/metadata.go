package store

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"time"

	"github.com/andreeyka/llm-guard/engine"
)

func metadataAAD(domain, ns, chain, id, epoch string, expires int64) []byte {
	var b bytes.Buffer
	b.WriteString("metadata-v2:" + domain)
	for _, v := range []string{ns, chain, id, epoch} {
		putString(&b, v)
	}
	binary.Write(&b, binary.BigEndian, expires)
	return b.Bytes()
}
func tag(key StorageKey, data []byte) ([]byte, error) {
	if key.ID == "" || len(key.ID) > 1024 || len(key.Bytes) != 32 {
		return nil, ErrKeyUnavailable
	}
	subkey := derive(key.Bytes, "metadata-authentication-v2")
	defer clear(subkey)
	h := hmac.New(sha256.New, subkey)
	h.Write(data)
	return h.Sum(nil), nil
}
func (s *Store) proof(ctx context.Context, scope engine.Scope, domain, chain, id string, expires int64) (string, []byte, error) {
	key, err := s.opts.Keys.Current(ctx, scope)
	if err != nil {
		return "", nil, ErrKeyUnavailable
	}
	proof, err := tag(key, metadataAAD(domain, s.scopeKey(scope), chain, id, key.ID, expires))
	return key.ID, proof, err
}
func (s *Store) verifyProof(ctx context.Context, scope engine.Scope, domain, chain, id, epoch string, expires int64, proof []byte) error {
	if len(proof) != 32 || len(chain) != 64 || epoch == "" || len(epoch) > 1024 {
		return ErrCorrupt
	}
	key, err := s.opts.Keys.Lookup(ctx, scope, epoch)
	if err != nil || key.ID != epoch {
		return ErrKeyUnavailable
	}
	want, err := tag(key, metadataAAD(domain, s.scopeKey(scope), chain, id, epoch, expires))
	if err != nil {
		return err
	}
	if !hmac.Equal(want, proof) {
		return ErrCorrupt
	}
	return nil
}
func (s *Store) chainProof(ctx context.Context, scope engine.Scope, chain string, expires int64) (string, []byte, error) {
	return s.proof(ctx, scope, "chain", chain, "", expires)
}
func (s *Store) renewalProof(ctx context.Context, scope engine.Scope, chain, id string) (string, []byte, error) {
	return s.proof(ctx, scope, "renewal", chain, id, 0)
}
func (s *Store) checkChain(ctx context.Context, tx *sql.Tx, scope engine.Scope, chain string, now time.Time) (int64, bool, error) {
	var expires int64
	var epoch string
	var proof []byte
	err := tx.QueryRowContext(ctx, "SELECT expires,CASE WHEN length(CAST(epoch AS BLOB))<=1024 THEN epoch ELSE NULL END,CASE WHEN length(proof)=32 THEN proof ELSE NULL END FROM state_chains WHERE scope=? AND chain=?", s.scopeKey(scope), chain).Scan(&expires, &epoch, &proof)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, databaseError(ctx, err)
	}
	// Expiry is a deletion decision, not authorization to release secrets. Missing
	// keys or a forged past timestamp must not prevent expiry or other tenants.
	if expires <= now.UnixNano() {
		return expires, true, nil
	}
	if err = s.verifyProof(ctx, scope, "chain", chain, "", epoch, expires, proof); err != nil {
		return 0, false, err
	}
	return expires, true, nil
}
func (s *Store) completed(ctx context.Context, tx *sql.Tx, scope engine.Scope, chain, id string, now time.Time) (bool, error) {
	var epoch string
	var proof []byte
	err := tx.QueryRowContext(ctx, "SELECT CASE WHEN length(CAST(epoch AS BLOB))<=1024 THEN epoch ELSE NULL END,CASE WHEN length(proof)=32 THEN proof ELSE NULL END FROM state_renewals WHERE scope=? AND chain=? AND completed=?", s.scopeKey(scope), chain, id).Scan(&epoch, &proof)
	if errors.Is(err, sql.ErrNoRows) {
		p, ok, err := s.load(ctx, tx, scope, id, now)
		return ok && s.chainKey(scope, p.ChainID) == chain, err
	}
	if err != nil {
		return false, databaseError(ctx, err)
	}
	err = s.verifyProof(ctx, scope, "renewal", chain, id, epoch, 0, proof)
	return err == nil, err
}
