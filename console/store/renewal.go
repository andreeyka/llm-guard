package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"errors"
	"time"

	"github.com/andreeyka/llm-guard/engine"
)

func renewalAAD(scope engine.Scope, chain, id, epoch string) []byte {
	var b bytes.Buffer
	b.WriteString("llm-guard/state/renewal\x00")
	binary.Write(&b, binary.BigEndian, uint32(schemaVersion))
	for _, v := range []string{namespace(scope), chain, id, epoch} {
		putString(&b, v)
	}
	return b.Bytes()
}
func (s *Store) renewalProof(ctx context.Context, scope engine.Scope, chain, id string) (string, []byte, error) {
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
	return key.ID, a.Seal(nonce, nonce, nil, renewalAAD(scope, chain, id, key.ID)), nil
}
func (s *Store) completed(ctx context.Context, tx *sql.Tx, scope engine.Scope, chain, id string, now time.Time) (bool, error) {
	var epoch string
	var proof []byte
	err := tx.QueryRowContext(ctx, "SELECT CASE WHEN length(CAST(epoch AS BLOB))<=1024 THEN epoch ELSE NULL END,CASE WHEN length(proof)=28 THEN proof ELSE NULL END FROM state_renewals WHERE scope=? AND chain=? AND completed=?", namespace(scope), chain, id).Scan(&epoch, &proof)
	if errors.Is(err, sql.ErrNoRows) {
		p, ok, err := s.load(ctx, tx, scope, id, now)
		return ok && p.ChainID == chain, err
	}
	if err != nil {
		return false, databaseError(ctx, err)
	}
	if len(proof) != 28 || valid(scope, epoch) != nil {
		return false, ErrCorrupt
	}
	key, err := s.opts.Keys.Lookup(ctx, scope, epoch)
	if err != nil || key.ID != epoch {
		return false, ErrKeyUnavailable
	}
	a, err := aead(key)
	if err != nil {
		return false, err
	}
	if _, err = a.Open(nil, proof[:a.NonceSize()], proof[a.NonceSize():], renewalAAD(scope, chain, id, epoch)); err != nil {
		return false, ErrCorrupt
	}
	return true, nil
}
