// Package store provides encrypted SQLite conversation history for both hosts.
package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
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
	ErrInvalid        = errors.New("state store: invalid input")
	ErrConflict       = errors.New("state store: conflicting snapshot")
	ErrCorrupt        = errors.New("state store: corrupt or unauthenticated snapshot")
	ErrKeyUnavailable = errors.New("state store: encryption key unavailable")
	ErrLimit          = errors.New("state store: size limit exceeded")
	ErrStorage        = errors.New("state store: database operation failed")
)

// Options are immutable after Open. Zero limits use conservative defaults.
// Clock must be concurrency-safe; nil means time.Now. Path must be a local file
// in a host-owned directory. Run supplies optional background garbage collection.
type Options struct {
	Path               string
	TTL                time.Duration
	Keys               StorageKeyProvider
	Clock              func() time.Time
	MaxPairs           int
	MaxSnapshotBytes   int
	MaxEntriesPerChain int
	MaxEntries         int
	CleanupInterval    time.Duration
}

// Store owns its database connections, not Keys. It is safe for concurrent use,
// including multiple processes opening the same database on a local filesystem.
type Store struct {
	db        *sql.DB
	opts      Options
	closeOnce sync.Once
	closeErr  error
	done      chan struct{}
}

var _ engine.StateStore = (*Store)(nil)

const ddl = `
CREATE TABLE IF NOT EXISTS state_meta (singleton INTEGER PRIMARY KEY CHECK(singleton=1), version INTEGER NOT NULL);
INSERT OR IGNORE INTO state_meta VALUES(1,1);
CREATE TABLE IF NOT EXISTS state_chains (
 scope TEXT NOT NULL, chain TEXT NOT NULL, expires INTEGER NOT NULL,
 epoch TEXT NOT NULL, proof BLOB NOT NULL,
 PRIMARY KEY(scope,chain));
CREATE INDEX IF NOT EXISTS state_expiry ON state_chains(expires);
CREATE TABLE IF NOT EXISTS state_snapshots (
 scope TEXT NOT NULL, response TEXT NOT NULL, chain TEXT NOT NULL,
 version INTEGER NOT NULL, epoch TEXT NOT NULL, body BLOB NOT NULL,
 PRIMARY KEY(scope,response),
 FOREIGN KEY(scope,chain) REFERENCES state_chains(scope,chain) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS state_snapshot_chain ON state_snapshots(scope,chain);
CREATE TABLE IF NOT EXISTS state_renewals (
 scope TEXT NOT NULL, chain TEXT NOT NULL, completed TEXT NOT NULL,
 epoch TEXT NOT NULL, proof BLOB NOT NULL,
 PRIMARY KEY(scope,chain,completed),
 FOREIGN KEY(scope,chain) REFERENCES state_chains(scope,chain) ON DELETE CASCADE);
`

func Open(opts Options) (*Store, error) {
	if opts.Path == "" || opts.TTL <= 0 || opts.Keys == nil {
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
	if opts.MaxEntries == 0 {
		opts.MaxEntries = 100000
	}
	if opts.CleanupInterval == 0 {
		opts.CleanupInterval = min(opts.TTL, time.Minute)
	}
	if opts.MaxPairs < 1 || opts.MaxSnapshotBytes < 8 || opts.MaxSnapshotBytes > 1<<30 || opts.MaxEntriesPerChain < 1 || opts.MaxEntries < 1 || opts.CleanupInterval < 0 {
		return nil, ErrInvalid
	}
	path, err := filepath.Abs(opts.Path)
	if err != nil {
		return nil, ErrStorage
	}
	// SQLite inherits the main database mode for WAL/SHM sidecars. Do not chmod
	// an existing host file; reject an unsafe mode instead.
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
	db, err := sql.Open("sqlite3", u.String())
	if err != nil {
		return nil, ErrStorage
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db, opts: opts, done: make(chan struct{})}
	if _, err = db.Exec(ddl); err != nil {
		db.Close()
		return nil, ErrStorage
	}
	var version int
	if err = db.QueryRow("SELECT version FROM state_meta WHERE singleton=1").Scan(&version); err != nil || version != schemaVersion {
		db.Close()
		return nil, ErrCorrupt
	}
	return s, nil
}

func (s *Store) Close() error {
	s.closeOnce.Do(func() { close(s.done); s.closeErr = s.db.Close() })
	return s.closeErr
}
func namespace(scope engine.Scope) string {
	var b bytes.Buffer
	for _, v := range []string{scope.Tenant, scope.Client, scope.Backend} {
		putString(&b, v)
	}
	return base64.RawStdEncoding.EncodeToString(b.Bytes())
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
	var size int64
	err := tx.QueryRowContext(ctx, `SELECT CASE WHEN length(CAST(chain AS BLOB))<=1024 THEN chain ELSE NULL END,version,CASE WHEN length(CAST(epoch AS BLOB))<=1024 THEN epoch ELSE NULL END,length(CAST(body AS BLOB)),CASE WHEN typeof(body)='blob' AND length(body)<=? THEN body ELSE NULL END
 FROM state_snapshots WHERE scope=? AND response=?`, s.opts.MaxSnapshotBytes+28, namespace(scope), id).Scan(&chain, &version, &epoch, &size, &body)
	if errors.Is(err, sql.ErrNoRows) {
		return engine.StateSnapshot{}, false, nil
	}
	if err != nil {
		return engine.StateSnapshot{}, false, databaseError(ctx, err)
	}
	if valid(scope, chain, epoch) != nil || size > int64(s.opts.MaxSnapshotBytes+28) {
		return engine.StateSnapshot{}, false, ErrCorrupt
	}
	expires, found, err := s.checkChain(ctx, tx, scope, chain)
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

func (s *Store) Load(ctx context.Context, scope engine.Scope, id string) (p engine.StateSnapshot, ok bool, err error) {
	if err = valid(scope, id); err != nil {
		return
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error { var e error; p, ok, e = s.load(ctx, tx, scope, id, s.opts.Clock()); return e })
	if err != nil {
		return engine.StateSnapshot{}, false, err
	}
	return
}

func (s *Store) extend(ctx context.Context, tx *sql.Tx, scope engine.Scope, chain string, now time.Time) error {
	expires := now.Add(s.opts.TTL)
	if !expires.After(now) || expires.UnixNano() <= now.UnixNano() {
		return ErrInvalid
	}
	if _, _, err := s.checkChain(ctx, tx, scope, chain); err != nil {
		return err
	}
	epoch, proof, err := s.chainProof(ctx, scope, chain, expires.UnixNano())
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO state_chains(scope,chain,expires,epoch,proof) VALUES(?,?,?,?,?) ON CONFLICT(scope,chain) DO UPDATE SET expires=excluded.expires,epoch=excluded.epoch,proof=excluded.proof`, namespace(scope), chain, expires.UnixNano(), epoch, proof)
	return databaseError(ctx, err)
}

func (s *Store) capacity(ctx context.Context, tx *sql.Tx, scope engine.Scope, chain string, additional int) error {
	var local, total int
	err := tx.QueryRowContext(ctx, `SELECT
 (SELECT count(*) FROM state_snapshots WHERE scope=? AND chain=?)+(SELECT count(*) FROM state_renewals WHERE scope=? AND chain=?),
 (SELECT count(*) FROM state_snapshots)+(SELECT count(*) FROM state_renewals)`, namespace(scope), chain, namespace(scope), chain).Scan(&local, &total)
	if err != nil {
		return databaseError(ctx, err)
	}
	if additional > s.opts.MaxEntriesPerChain-local || additional > s.opts.MaxEntries-total {
		return ErrLimit
	}
	return nil
}

func (s *Store) insert(ctx context.Context, tx *sql.Tx, scope engine.Scope, id string, p engine.StateSnapshot) error {
	epoch, body, err := s.seal(ctx, scope, id, p)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO state_snapshots(scope,response,chain,version,epoch,body) VALUES(?,?,?,?,?,?)`, namespace(scope), id, p.ChainID, schemaVersion, epoch, body)
	return databaseError(ctx, err)
}

func (s *Store) Publish(ctx context.Context, scope engine.Scope, id string, p engine.StateSnapshot) error {
	if err := valid(scope, id); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(p.Pairs) == 0 {
		return nil
	}
	if p.ChainID != "" {
		if err := valid(scope, p.ChainID); err != nil {
			return err
		}
	}
	_, err := s.snapshotSize(p)
	if err != nil {
		return err
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		now := s.opts.Clock()
		if err := s.prune(ctx, tx, now); err != nil {
			return err
		}
		old, ok, err := s.load(ctx, tx, scope, id, now)
		if err != nil {
			return err
		}
		if ok {
			if (p.ChainID == "" || p.ChainID == old.ChainID) && sameMappings(old, p) {
				return nil
			}
			return ErrConflict
		}
		if p.ChainID == "" {
			p.ChainID = rand.Text()
		}
		if err = s.capacity(ctx, tx, scope, p.ChainID, 1); err != nil {
			return err
		}
		if err = s.extend(ctx, tx, scope, p.ChainID, now); err != nil {
			return err
		}
		return s.insert(ctx, tx, scope, id, p)
	})
}

func (s *Store) Renew(ctx context.Context, scope engine.Scope, parentID, completedID string, p engine.StateSnapshot) error {
	if err := valid(scope, parentID, completedID, p.ChainID); err != nil {
		return err
	}
	if len(p.Pairs) == 0 {
		return ErrInvalid
	}
	_, err := s.snapshotSize(p)
	if err != nil {
		return err
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		now := s.opts.Clock()
		if err := s.prune(ctx, tx, now); err != nil {
			return err
		}
		old, exists, err := s.load(ctx, tx, scope, parentID, now)
		if err != nil {
			return err
		}
		if exists && (old.ChainID != p.ChainID || !sameMappings(old, p)) {
			return ErrConflict
		}
		seen, err := s.completed(ctx, tx, scope, p.ChainID, completedID, now)
		if err != nil {
			return err
		}
		if seen {
			return nil
		}
		additional := 1
		if !exists {
			additional++
		}
		if err = s.capacity(ctx, tx, scope, p.ChainID, additional); err != nil {
			return err
		}
		if err = s.extend(ctx, tx, scope, p.ChainID, now); err != nil {
			return err
		}
		if !exists {
			if err = s.insert(ctx, tx, scope, parentID, p); err != nil {
				return err
			}
		}
		epoch, proof, err := s.renewalProof(ctx, scope, p.ChainID, completedID)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO state_renewals(scope,chain,completed,epoch,proof) VALUES(?,?,?,?,?)", namespace(scope), p.ChainID, completedID, epoch, proof)
		return databaseError(ctx, err)
	})
}

// Prune removes expired database rows. Detached snapshots held by active
// exchanges remain usable by Renew even after their original rows are removed.
func (s *Store) Prune(ctx context.Context) error {
	return s.transaction(ctx, func(tx *sql.Tx) error { return s.prune(ctx, tx, s.opts.Clock()) })
}

// Run blocks until cancellation, Close, or a cleanup error. Hosts must observe
// its error and decide whether to retry; failures are never silently swallowed.
func (s *Store) Run(ctx context.Context) error {
	ticker := time.NewTicker(s.opts.CleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.done:
			return nil
		case <-ticker.C:
			if err := s.Prune(ctx); err != nil {
				return err
			}
		}
	}
}
