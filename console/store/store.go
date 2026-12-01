// Package store provides encrypted SQLite conversation history for both hosts.
package store

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/andreeyka/llm-guard/engine"
	_ "github.com/mattn/go-sqlite3"
)

var (
	ErrRotationRequired = errors.New("state store: encryption epoch exhausted; history key rotation required")
	ErrInvalid          = errors.New("state store: invalid input")
	ErrConflict         = errors.New("state store: conflicting snapshot")
	ErrCorrupt          = errors.New("state store: corrupt or unauthenticated snapshot")
	ErrVersion          = errors.New("state store: unsupported schema version")
	ErrKeyUnavailable   = errors.New("state store: encryption key unavailable")
	ErrLimit            = errors.New("state store: size limit exceeded")
	ErrStorage          = errors.New("state store: database operation failed")
)

// IndexKeyProvider supplies a stable random 32-byte master key, distinct from
// data encryption and marker keys. Changing it requires offline reindexing.
type IndexKeyProvider interface {
	IndexKey(context.Context) ([]byte, error)
}
type Options struct {
	Path               string
	TTL                time.Duration
	Keys               StorageKeyProvider
	IndexKeys          IndexKeyProvider
	Clock              func() time.Time
	MaxPairs           int
	MaxSnapshotBytes   int
	MaxEntriesPerChain int
	MaxEntriesPerScope int
	Readers            int
	CleanupInterval    time.Duration
	// Called synchronously after maintenance failures. Must be fast and not panic.
	// Run retries on its next tick and still processes other chains/scopes.
	OnMaintenanceError func(error)
}
type Store struct {
	db, readDB            *sql.DB
	opts                  Options
	indexKey, metadataKey []byte
	closeOnce             sync.Once
	closeErr              error
	done                  chan struct{}
}

var _ engine.StateStore = (*Store)(nil)

func Open(opts Options) (*Store, error) {
	if opts.Path == "" || opts.TTL <= 0 || opts.Keys == nil || opts.IndexKeys == nil {
		return nil, ErrInvalid
	}
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	if opts.MaxPairs == 0 {
		opts.MaxPairs = 100000
	}
	if opts.MaxSnapshotBytes == 0 {
		opts.MaxSnapshotBytes = 32 << 20
	}
	if opts.MaxEntriesPerChain == 0 {
		opts.MaxEntriesPerChain = 10000
	}
	if opts.MaxEntriesPerScope == 0 {
		opts.MaxEntriesPerScope = 100000
	}
	if opts.Readers == 0 {
		opts.Readers = 4
	}
	if opts.CleanupInterval == 0 {
		opts.CleanupInterval = min(opts.TTL, time.Minute)
	}
	if opts.MaxPairs < 1 || opts.MaxSnapshotBytes < 12 || opts.MaxSnapshotBytes > 1<<30 || opts.MaxEntriesPerChain < 1 || opts.MaxEntriesPerScope < 1 || opts.Readers < 1 || opts.CleanupInterval < 0 {
		return nil, ErrInvalid
	}
	root, err := opts.IndexKeys.IndexKey(context.Background())
	if err != nil || len(root) != 32 {
		return nil, ErrKeyUnavailable
	}
	s := &Store{opts: opts, indexKey: derive(root, "index-v2"), metadataKey: derive(root, "scope-envelope-v2"), done: make(chan struct{})}
	path, err := filepath.Abs(opts.Path)
	if err != nil {
		return nil, ErrStorage
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err == nil {
		err = f.Close()
	} else if errors.Is(err, os.ErrExist) {
		var info os.FileInfo
		info, err = os.Lstat(path)
		if err == nil && (!info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0) {
			return nil, ErrInvalid
		}
	}
	if err != nil {
		return nil, ErrStorage
	}
	u := url.URL{Scheme: "file", Path: path}
	q := u.Query()
	q.Set("_journal_mode", "WAL")
	q.Set("_synchronous", "FULL")
	q.Set("_foreign_keys", "on")
	q.Set("_busy_timeout", "5000")
	q.Set("_txlock", "immediate")
	u.RawQuery = q.Encode()
	s.db, err = sql.Open("sqlite3", u.String())
	if err != nil {
		return nil, ErrStorage
	}
	s.db.SetMaxOpenConns(1)
	if err = s.initialize(); err != nil {
		s.db.Close()
		return nil, err
	}
	q.Set("mode", "ro")
	q.Set("_query_only", "on")
	q.Set("_txlock", "deferred")
	q.Del("_journal_mode")
	u.RawQuery = q.Encode()
	s.readDB, err = sql.Open("sqlite3", u.String())
	if err != nil {
		s.db.Close()
		return nil, ErrStorage
	}
	s.readDB.SetMaxOpenConns(opts.Readers)
	s.readDB.SetMaxIdleConns(opts.Readers)
	if err = s.readDB.Ping(); err != nil {
		s.Close()
		return nil, ErrStorage
	}
	return s, nil
}
func (s *Store) initialize() error {
	// Databases already at the current schema need only reads. Re-running CREATE IF NOT EXISTS under
	// an immediate transaction would starve new readers behind an active writer.
	if ready, err := s.verifySchema(s.db); ready || err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return ErrStorage
	}
	defer tx.Rollback()
	// A competing opener may have created or migrated the schema before our lock.
	if ready, err := s.verifySchema(tx); ready || err != nil {
		return err
	}
	if _, err = tx.Exec(ddl); err != nil {
		return ErrStorage
	}
	check := derive(s.indexKey, "database-index-check-v2")
	if _, err = tx.Exec("INSERT OR IGNORE INTO state_meta(singleton,version,index_check) VALUES(1,?,?)", schemaVersion, check); err != nil {
		return ErrStorage
	}
	// V2 did not count encryptions. Unlike the journal, migration assumes the
	// operational scale of snapshot turnover under retention and quotas is
	// well below the budget; quotas alone do not bound lifetime encryptions.
	// Start accounting at zero rather than forcing immediate rotation; this
	// does not reconstruct historical usage, so operators must rotate old keys.
	if _, err = tx.Exec(`INSERT OR IGNORE INTO state_epoch_usage SELECT epoch,0 FROM state_epochs;
UPDATE state_meta SET version=3 WHERE singleton=1;
PRAGMA user_version=3;`); err != nil {
		return ErrStorage
	}
	return databaseError(context.Background(), tx.Commit())
}

type schemaReader interface{ QueryRow(string, ...any) *sql.Row }

func (s *Store) verifySchema(q schemaReader) (bool, error) {
	var exists bool
	if err := q.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='state_meta')").Scan(&exists); err != nil {
		return false, ErrStorage
	}
	if !exists {
		return false, nil
	}
	var version int
	if err := q.QueryRow("SELECT version FROM state_meta WHERE singleton=1").Scan(&version); err != nil {
		return true, ErrCorrupt
	}
	if version != schemaVersion && version != 2 {
		return true, ErrVersion
	}
	var stored []byte
	if err := q.QueryRow("SELECT CASE WHEN length(index_check)=32 THEN index_check ELSE NULL END FROM state_meta WHERE singleton=1").Scan(&stored); err != nil {
		return true, ErrCorrupt
	}
	if !hmac.Equal(stored, derive(s.indexKey, "database-index-check-v2")) {
		return true, ErrKeyUnavailable
	}
	return version == schemaVersion, nil
}
func (s *Store) Close() error {
	s.closeOnce.Do(func() {
		close(s.done)
		if s.readDB != nil {
			s.closeErr = s.readDB.Close()
		}
		s.closeErr = errors.Join(s.closeErr, s.db.Close())
	})
	return s.closeErr
}
func valid(scope engine.Scope, ids ...string) error {
	for _, v := range append([]string{scope.Tenant, scope.Client, scope.Backend}, ids...) {
		if v == "" || len(v) > 1024 {
			return ErrInvalid
		}
	}
	return nil
}
func databaseError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return ErrStorage
}
func (s *Store) transaction(ctx context.Context, fn func(*sql.Tx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return databaseError(ctx, err)
	}
	defer tx.Rollback()
	if err = fn(tx); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return databaseError(ctx, tx.Commit())
}
func (s *Store) load(ctx context.Context, tx *sql.Tx, scope engine.Scope, id string, now time.Time) (engine.StateSnapshot, bool, error) {
	var chain, epoch string
	var version int
	var body []byte
	err := tx.QueryRowContext(ctx, `SELECT CASE WHEN length(chain)=64 THEN chain ELSE NULL END,version,CASE WHEN length(CAST(epoch AS BLOB))<=1024 THEN epoch ELSE NULL END,CASE WHEN typeof(body)='blob' AND length(body)<=? THEN body ELSE NULL END FROM state_snapshots WHERE scope=? AND response=?`, s.opts.MaxSnapshotBytes+28, s.scopeKey(scope), id).Scan(&chain, &version, &epoch, &body)
	if errors.Is(err, sql.ErrNoRows) {
		return engine.StateSnapshot{}, false, nil
	}
	if err != nil {
		return engine.StateSnapshot{}, false, databaseError(ctx, err)
	}
	expires, found, err := s.checkChain(ctx, tx, scope, chain, now)
	if err != nil {
		return engine.StateSnapshot{}, false, err
	}
	if !found {
		return engine.StateSnapshot{}, false, ErrCorrupt
	}
	if now.UnixNano() >= expires {
		return engine.StateSnapshot{}, false, nil
	}
	p, err := s.unseal(ctx, scope, id, chain, epoch, version, body)
	return p, err == nil, err
}
func (s *Store) Load(ctx context.Context, scope engine.Scope, id string) (engine.StateSnapshot, bool, error) {
	if err := valid(scope, id); err != nil {
		return engine.StateSnapshot{}, false, err
	}
	tx, err := s.readDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return engine.StateSnapshot{}, false, databaseError(ctx, err)
	}
	defer tx.Rollback()
	p, ok, err := s.load(ctx, tx, scope, s.responseKey(scope, id), s.opts.Clock())
	if err != nil {
		return engine.StateSnapshot{}, false, err
	}
	if err = tx.Commit(); err != nil {
		return engine.StateSnapshot{}, false, databaseError(ctx, err)
	}
	return p, ok, nil
}

// Expired address replacement is a separate, bounded transaction, never a
// global sweep in Publish/Renew. No keys or proofs are needed to delete.
func (s *Store) expireTargets(ctx context.Context, scope engine.Scope, id, chain string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM state_chains WHERE scope=? AND expires<=? AND (chain=? OR chain IN(SELECT chain FROM state_snapshots WHERE scope=? AND response=?))`, s.scopeKey(scope), now.UnixNano(), chain, s.scopeKey(scope), id)
	return databaseError(ctx, err)
}
func (s *Store) capacity(ctx context.Context, tx *sql.Tx, scope engine.Scope, chain string, n int) error {
	var local, total int
	err := tx.QueryRowContext(ctx, `SELECT COALESCE((SELECT entries FROM state_chains WHERE scope=? AND chain=?),0),COALESCE((SELECT entries FROM state_scopes WHERE scope=?),0)`, s.scopeKey(scope), chain, s.scopeKey(scope)).Scan(&local, &total)
	if err != nil {
		return databaseError(ctx, err)
	}
	if n > s.opts.MaxEntriesPerChain-local || n > s.opts.MaxEntriesPerScope-total {
		return ErrLimit
	}
	return nil
}
func (s *Store) extend(ctx context.Context, tx *sql.Tx, scope engine.Scope, chain string, now time.Time) error {
	expires := now.Add(s.opts.TTL)
	if !expires.After(now) || expires.UnixNano() <= now.UnixNano() {
		return ErrInvalid
	}
	if _, _, err := s.checkChain(ctx, tx, scope, chain, now); err != nil {
		return err
	}
	if err := s.ensureScope(ctx, tx, scope); err != nil {
		return err
	}
	epoch, proof, err := s.chainProof(ctx, scope, chain, expires.UnixNano())
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO state_chains(scope,chain,expires,epoch,proof) VALUES(?,?,?,?,?) ON CONFLICT(scope,chain) DO UPDATE SET expires=excluded.expires,epoch=excluded.epoch,proof=excluded.proof`, s.scopeKey(scope), chain, expires.UnixNano(), epoch, proof)
	return databaseError(ctx, err)
}
func (s *Store) insert(ctx context.Context, tx *sql.Tx, scope engine.Scope, id string, p engine.StateSnapshot) error {
	epoch, body, err := s.seal(ctx, tx, scope, id, p)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO state_snapshots(scope,response,chain,version,epoch,body) VALUES(?,?,?,?,?,?)`, s.scopeKey(scope), id, s.chainKey(scope, p.ChainID), snapshotVersion, epoch, body)
	return databaseError(ctx, err)
}
func (s *Store) Publish(ctx context.Context, scope engine.Scope, id string, p engine.StateSnapshot) error {
	if err := valid(scope, id); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.ChainID != "" {
		if err := valid(scope, p.ChainID); err != nil {
			return err
		}
	}
	if _, err := s.snapshotSize(p); err != nil {
		return err
	}
	now := s.opts.Clock()
	id = s.responseKey(scope, id)
	chain := ""
	if p.ChainID != "" {
		chain = s.chainKey(scope, p.ChainID)
	}
	if err := s.expireTargets(ctx, scope, id, chain, now); err != nil {
		return err
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		old, ok, err := s.load(ctx, tx, scope, id, now)
		if err != nil {
			return err
		}
		if ok {
			if (p.ChainID == "" || p.ChainID == old.ChainID) && sameMappings(old, p) {
				return s.rewrapChain(ctx, tx, scope, s.chainKey(scope, old.ChainID))
			}
			return ErrConflict
		}
		if p.ChainID == "" {
			p.ChainID = rand.Text()
		}
		chain = s.chainKey(scope, p.ChainID)
		if err = s.capacity(ctx, tx, scope, chain, 1); err != nil {
			return err
		}
		if err = s.rewrapChain(ctx, tx, scope, chain); err != nil {
			return err
		}
		if err = s.extend(ctx, tx, scope, chain, now); err != nil {
			return err
		}
		return s.insert(ctx, tx, scope, id, p)
	})
}
func (s *Store) Renew(ctx context.Context, scope engine.Scope, parentID, completedID string, p engine.StateSnapshot) error {
	if err := valid(scope, parentID, completedID, p.ChainID); err != nil {
		return err
	}
	if _, err := s.snapshotSize(p); err != nil {
		return err
	}
	now := s.opts.Clock()
	chain := s.chainKey(scope, p.ChainID)
	parentID = s.responseKey(scope, parentID)
	completedID = s.responseKey(scope, completedID)
	if err := s.expireTargets(ctx, scope, parentID, chain, now); err != nil {
		return err
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		old, exists, err := s.load(ctx, tx, scope, parentID, now)
		if err != nil {
			return err
		}
		if exists && (old.ChainID != p.ChainID || !sameMappings(old, p)) {
			return ErrConflict
		}
		seen, err := s.completed(ctx, tx, scope, chain, completedID, now)
		if err != nil {
			return err
		}
		if err = s.rewrapChain(ctx, tx, scope, chain); err != nil {
			return err
		}
		if seen {
			return nil
		}
		n := 1
		if !exists {
			n++
		}
		if err = s.capacity(ctx, tx, scope, chain, n); err != nil {
			return err
		}
		if err = s.extend(ctx, tx, scope, chain, now); err != nil {
			return err
		}
		if !exists {
			if err = s.insert(ctx, tx, scope, parentID, p); err != nil {
				return err
			}
		}
		epoch, proof, err := s.renewalProof(ctx, scope, chain, completedID)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO state_renewals(scope,chain,completed,epoch,proof) VALUES(?,?,?,?,?)`, s.scopeKey(scope), chain, completedID, epoch, proof)
		return databaseError(ctx, err)
	})
}
