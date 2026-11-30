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

var ErrRevealRequired = errors.New("journal reveal permission required")

var ErrKeyUnavailable = errors.New("journal encryption key unavailable")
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
	if len(b) < a.NonceSize()+a.Overhead() {
		return nil, ErrCorrupt
	}
	p, err := a.Open(nil, b[:a.NonceSize()], b[a.NonceSize():], associated(id, kind, k.ID))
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
}

func (s *Store) secret(ctx context.Context, q queryer, id, kind string) (string, error) {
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
	k, err := s.keys.Lookup(ctx, epoch)
	if err != nil || k.ID != epoch {
		return "", fmt.Errorf("%w: epoch %s", ErrKeyUnavailable, epoch)
	}
	p, err := unseal(k, id, kind, b)
	return string(p), err
}
func hitKind(id, field string) string {
	b, _ := json.Marshal([]string{"hit", id, field})
	return string(b)
}

// EpochReferences counts retained encrypted cells. Retire an epoch only after
// every writer has switched and this count is zero; expiry alone is insufficient.
func (s *Store) EpochReferences(ctx context.Context) (map[string]int64, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT epoch,count(*) FROM (SELECT epoch FROM secrets UNION ALL SELECT epoch FROM versions) GROUP BY epoch")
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

// Rewrap rotates one bounded batch atomically; callers repeat until references
// to older epochs disappear. Failed authentication never overwrites a cell.
func (s *Store) Rewrap(ctx context.Context) (err error) {
	s.rewrapMu.Lock()
	defer s.rewrapMu.Unlock()
	defer func() {
		if err != nil {
			s.reportMaintenance(err)
		} else if s.rewrapAfter == [2]int64{} {
			s.clearMaintenance()
		}
	}()
	active, e := s.ActiveEpoch(ctx)
	if e != nil {
		return e
	}
	var needed bool
	e = s.db.QueryRowContext(ctx, `SELECT COALESCE((SELECT seals FROM epoch_usage WHERE epoch=?),0)>? OR EXISTS(SELECT 1 FROM secrets WHERE epoch<>?) OR EXISTS(SELECT 1 FROM versions WHERE epoch<>?)`, active, SealBudget-256, active, active).Scan(&needed)
	if e != nil {
		return e
	}
	if !needed {
		s.rewrapAfter = [2]int64{}
		return nil
	}
	// Reserve the maximum batch before any seal, even if only part is used.
	k, err := s.reserveKey(ctx, 256)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var failures error
	cursors := s.rewrapAfter
	for table := 0; table < 2; table++ {
		query := "SELECT rowid,owner,kind,epoch,data FROM secrets WHERE rowid>? AND epoch<>? ORDER BY rowid LIMIT 128"
		if table == 1 {
			query = "SELECT rowid,rule_id,revision,epoch,yaml FROM versions WHERE rowid>? AND epoch<>? ORDER BY rowid LIMIT 128"
		}
		rows, e := tx.QueryContext(ctx, query, cursors[table], k.ID)
		if e != nil {
			return e
		}
		type cell struct {
			row             int64
			id, kind, epoch string
			b               []byte
		}
		var cells []cell
		for rows.Next() {
			var c cell
			if e = rows.Scan(&c.row, &c.id, &c.kind, &c.epoch, &c.b); e != nil {
				rows.Close()
				return e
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
			old, e := s.keys.Lookup(ctx, c.epoch)
			if e != nil || old.ID != c.epoch {
				failures = errors.Join(failures, ErrKeyUnavailable)
				continue
			}
			id, kind := c.id, c.kind
			if table == 1 {
				id, kind = versionID(c.id, c.kind), "rule_yaml"
			}
			p, e := unseal(old, id, kind, c.b)
			if e != nil {
				failures = errors.Join(failures, e)
				continue
			}
			if table == 0 {
				e = s.putSecret(ctx, tx, k, c.id, c.kind, string(p))
			} else {
				var b []byte
				b, e = seal(k, id, kind, p)
				if e == nil {
					_, e = tx.ExecContext(ctx, "UPDATE versions SET epoch=?,yaml=? WHERE rule_id=? AND revision=?", k.ID, b, c.id, c.kind)
				}
			}
			if e != nil {
				return e
			}
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	s.rewrapAfter = cursors
	return failures
}

func (s *Store) revealHit(ctx context.Context, q queryer, h *Hit) error {
	var err error
	if h.Original, err = s.secret(ctx, q, h.FlowID, hitKind(h.ID, "original")); err != nil {
		return err
	}
	h.Path, err = s.secret(ctx, q, h.FlowID, hitKind(h.ID, "path"))
	return err
}

func versionID(rule, revision string) string {
	b, _ := json.Marshal([]string{rule, revision})
	return string(b)
}
