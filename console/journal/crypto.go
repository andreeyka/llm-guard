package journal

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// ErrRevealRequired is returned when a read needs originals but the context
// does not disclose them.
var ErrRevealRequired = errors.New("journal reveal permission required")

// ErrKeyUnavailable is returned when a journal encryption or fingerprint key
// cannot be read or does not match the stored data.
var ErrKeyUnavailable = errors.New("journal encryption key unavailable")

// ErrCorrupt is returned when encrypted journal data fails authentication or
// stored rows are inconsistent.
var ErrCorrupt = errors.New("journal encrypted data authentication failed")

// Key is an independent journal encryption epoch, never a history or marker key.
type Key struct {
	ID    string
	Bytes []byte
}

// KeyProvider must be concurrency-safe. An epoch ID permanently identifies the
// same key material; never replace a key while keeping its ID.
type KeyProvider interface {
	// FingerprintKey returns the stable 32-byte HMAC key for value fingerprints.
	// It is independent of encryption epochs and never stored in journal.db.
	FingerprintKey(context.Context) ([]byte, error)
	Current(context.Context) (Key, error)
	Lookup(context.Context, string) (Key, error)
}

type disclosureKey struct{}

// WithoutOriginals makes reads metadata-only, without consulting encryption keys.
// It also removes any inherited WithOriginals grant.
func WithoutOriginals(ctx context.Context) context.Context {
	return context.WithValue(ctx, disclosureKey{}, false)
}

// WithOriginals grants a trusted internal read access to decrypted fields.
// User-facing callers must check reveal permission before adding this marker.
func WithOriginals(ctx context.Context) context.Context {
	return context.WithValue(ctx, disclosureKey{}, true)
}
func disclose(ctx context.Context) bool { v, _ := ctx.Value(disclosureKey{}).(bool); return v }

func aead(k Key) (cipher.AEAD, error) {
	if k.ID == "" || len(k.Bytes) != 32 {
		return nil, ErrKeyUnavailable
	}
	b, err := aes.NewCipher(k.Bytes)
	if err != nil {
		return nil, ErrKeyUnavailable
	}
	return cipher.NewGCM(b)
}
func associated(id, kind, epoch string) []byte {
	b, _ := json.Marshal([]any{"llm-guard/journal", cipherVersion, id, kind, epoch})
	return b
}
func seal(k Key, id, kind string, value []byte) ([]byte, error) {
	a, err := aead(k)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	return a.Seal(nonce, nonce, value, associated(id, kind, k.ID)), nil
}
func unseal(k Key, id, kind string, b []byte) ([]byte, error) {
	a, err := aead(k)
	if err != nil {
		return nil, err
	}
	return unsealWith(a, id, kind, k.ID, b)
}

// aeadCache belongs to one read or maintenance call, never to the Store.
type aeadCache struct {
	keys KeyProvider
	m    map[string]cipher.AEAD
	errs map[string]error
}

func (c *aeadCache) get(ctx context.Context, epoch string) (cipher.AEAD, error) {
	if a, ok := c.m[epoch]; ok {
		return a, nil
	}
	if err, ok := c.errs[epoch]; ok {
		return nil, err
	}
	k, err := c.keys.Lookup(ctx, epoch)
	var a cipher.AEAD
	if err != nil || k.ID != epoch {
		err = fmt.Errorf("%w: epoch %s", ErrKeyUnavailable, epoch)
	} else {
		a, err = aead(k)
	}
	if c.m == nil {
		c.m = make(map[string]cipher.AEAD)
		c.errs = make(map[string]error)
	}
	if err != nil {
		c.errs[epoch] = err
		return nil, err
	}
	c.m[epoch] = a
	return a, nil
}

func unsealWith(a cipher.AEAD, id, kind, epoch string, b []byte) ([]byte, error) {
	if len(b) < a.NonceSize()+a.Overhead() {
		return nil, ErrCorrupt
	}
	p, err := a.Open(nil, b[:a.NonceSize()], b[a.NonceSize():], associated(id, kind, epoch))
	if err != nil {
		return nil, ErrCorrupt
	}
	return p, nil
}
func (s *Store) putSecret(ctx context.Context, tx *sql.Tx, k Key, id, kind, value string) error {
	b, err := seal(k, id, kind, []byte(value))
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO secrets VALUES(?,?,?,?) ON CONFLICT(owner,kind) DO UPDATE SET epoch=excluded.epoch,data=excluded.data", id, kind, k.ID, b)
	return err
}

type queryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	PrepareContext(context.Context, string) (*sql.Stmt, error)
}

func (s *Store) secret(ctx context.Context, q queryer, cache *aeadCache, id, kind string) (string, error) {
	if !disclose(ctx) {
		return "", nil
	}
	var epoch string
	var b []byte
	if err := q.QueryRowContext(ctx, "SELECT epoch,data FROM secrets WHERE owner=? AND kind=?", id, kind).Scan(&epoch, &b); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", fmt.Errorf("%w: missing encrypted cell", ErrCorrupt)
		}
		return "", err
	}
	a, err := cache.get(ctx, epoch)
	if err != nil {
		return "", err
	}
	p, err := unsealWith(a, id, kind, epoch, b)
	defer clear(p)
	return string(p), err
}
func hitKind(id, field string) string {
	b, _ := json.Marshal([]string{"hit", id, field})
	return string(b)
}

// EpochReferences counts retained encrypted cells. Retire an epoch only after
// every writer has switched and this count is zero; expiry alone is insufficient.
func (s *Store) EpochReferences(ctx context.Context) (map[string]int64, error) {
	rows, err := s.readDB.QueryContext(ctx, "SELECT epoch,count(*) FROM (SELECT epoch FROM secrets UNION ALL SELECT epoch FROM versions) GROUP BY epoch")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var e string
		var n int64
		if err = rows.Scan(&e, &n); err != nil {
			return nil, err
		}
		out[e] = n
	}
	return out, rows.Err()
}

var testHookBeforeRewrapSnapshot func()

// Rewrap rotates one bounded batch. Candidates are authenticated in a snapshot;
// conditional updates never overwrite cells replaced or pruned by another writer.
func (s *Store) Rewrap(ctx context.Context) (err error) {
	s.rewrapMu.Lock()
	defer s.rewrapMu.Unlock()
	if s.rewrapAfter == [2]int64{} {
		s.rewrapPassFailed = false
	}
	defer func() {
		if err != nil {
			s.rewrapPassFailed = true
			s.reportMaintenance(err)
		} else if s.rewrapAfter == [2]int64{} && !s.rewrapPassFailed {
			s.clearMaintenance()
		}
	}()
	if testHookBeforeRewrapSnapshot != nil {
		testHookBeforeRewrapSnapshot()
	}
	read, err := s.readDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer read.Rollback()
	active, err := s.activeEpoch(ctx, read)
	if err != nil {
		return err
	}
	var needed bool
	if err = read.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM secrets WHERE epoch<>?) OR EXISTS(SELECT 1 FROM versions WHERE epoch<>?)`, active, active).Scan(&needed); err != nil {
		return err
	}
	if !needed {
		s.rewrapAfter = [2]int64{}
		return nil
	}
	type cell struct {
		table           int
		row             int64
		id, kind, epoch string
		data, plaintext []byte
	}
	var ready []cell
	defer func() {
		for i := range ready {
			clear(ready[i].plaintext)
		}
	}()
	cache := aeadCache{keys: s.keys}
	var failures error
	cursors := s.rewrapAfter
	for table := 0; table < 2; table++ {
		query := "SELECT rowid,owner,kind,epoch,data FROM secrets WHERE rowid>? AND epoch<>? ORDER BY rowid LIMIT 128"
		if table == 1 {
			query = "SELECT rowid,rule_id,revision,epoch,yaml FROM versions WHERE rowid>? AND epoch<>? ORDER BY rowid LIMIT 128"
		}
		rows, e := read.QueryContext(ctx, query, cursors[table], active)
		if e != nil {
			return e
		}
		var cells []cell
		for rows.Next() {
			c := cell{table: table}
			if e = rows.Scan(&c.row, &c.id, &c.kind, &c.epoch, &c.data); e != nil {
				rows.Close()
				return e
			}
			if table == 1 {
				c.id, c.kind = versionID(c.id, c.kind), "rule_yaml"
			}
			cells = append(cells, c)
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return e
		}
		if len(cells) == 0 {
			cursors[table] = 0
		}
		for _, c := range cells {
			cursors[table] = c.row
			a, e := cache.get(ctx, c.epoch)
			if e == nil {
				c.plaintext, e = unsealWith(a, c.id, c.kind, c.epoch, c.data)
			}
			if e != nil {
				failures = errors.Join(failures, e)
				s.rewrapPassFailed = true
				continue
			}
			ready = append(ready, c)
		}
	}
	// Release the snapshot before reserving a durable budget or waiting for a writer.
	if err = read.Rollback(); err != nil {
		return err
	}
	if len(ready) == 0 {
		s.rewrapAfter = cursors
		return failures
	}
	k, err := s.reserveKey(ctx, int64(len(ready)))
	if err != nil {
		return errors.Join(failures, err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errors.Join(failures, err)
	}
	defer tx.Rollback()
	for i := range ready {
		c := &ready[i]
		// The head may change after the snapshot. A committed reservation is
		// never refunded, but a cell already in that epoch needs no new seal.
		if c.epoch == k.ID {
			clear(c.plaintext)
			continue
		}
		data, e := seal(k, c.id, c.kind, c.plaintext)
		clear(c.plaintext)
		if e != nil {
			return errors.Join(failures, e)
		}
		query := "UPDATE secrets SET epoch=?,data=? WHERE rowid=? AND epoch=? AND data=?"
		if c.table == 1 {
			query = "UPDATE versions SET epoch=?,yaml=? WHERE rowid=? AND epoch=? AND yaml=?"
		}
		if _, e = tx.ExecContext(ctx, query, k.ID, data, c.row, c.epoch, c.data); e != nil {
			return errors.Join(failures, e)
		}
	}
	if err = tx.Commit(); err != nil {
		return errors.Join(failures, err)
	}
	s.rewrapAfter = cursors
	return failures
}

func (s *Store) revealHit(ctx context.Context, q queryer, cache *aeadCache, h *Hit) error {
	var err error
	if h.Original, err = s.secret(ctx, q, cache, h.FlowID, hitKind(h.ID, "original")); err != nil {
		return err
	}
	h.Path, err = s.secret(ctx, q, cache, h.FlowID, hitKind(h.ID, "path"))
	return err
}

func versionID(rule, revision string) string {
	b, _ := json.Marshal([]string{rule, revision})
	return string(b)
}
