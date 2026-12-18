package journal

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/andreeyka/llm-guard/console/internal/sqlitefile"
)

// Store is the SQLite AI journal. Path, bodies, hit originals and rule
// sources are encrypted under keys from a [KeyProvider]; flows expire after
// the retention TTL. It is safe for concurrent use.
type Store struct {
	db     *sql.DB
	readDB *sql.DB
	path   string
	ttl    time.Duration
	now    func() time.Time
	// salt keys the value fingerprints. It survives journal resets so a
	// value keeps its fingerprint, and verdicts keep their meaning.
	salt             []byte
	keys             KeyProvider
	rewrapMu         sync.Mutex
	rewrapAfter      [2]int64
	rewrapPassFailed bool
	healthMu         sync.RWMutex
	maintenanceError string
}

// schemaVersion identifies the table layout. Opening a journal written with
// another layout fails instead of discarding its history: an older layout needs
// an explicit migration, a newer one a newer build.
const schemaVersion = 5

// The encrypted cell format has not changed: existing schema-3 ciphertext
// remains readable without decrypting during the layout upgrade.
const cipherVersion = 3

const schema = `
 CREATE TABLE flows(id TEXT PRIMARY KEY, finished INTEGER NOT NULL, revision TEXT NOT NULL,
  status TEXT NOT NULL, endpoint TEXT NOT NULL, request_bytes INTEGER, processing_ns INTEGER, findings INTEGER,
  summary BLOB NOT NULL, bodies BLOB NOT NULL);
 CREATE INDEX flows_finished ON flows(finished DESC, id DESC);
 CREATE INDEX flows_status ON flows(status, finished DESC, id DESC);
 CREATE INDEX flows_endpoint ON flows(endpoint, finished DESC, id DESC);
 CREATE INDEX flows_findings ON flows(finished DESC, id DESC) WHERE findings > 0;
 CREATE TABLE secrets(owner TEXT NOT NULL REFERENCES flows(id) ON DELETE CASCADE, kind TEXT NOT NULL, epoch TEXT NOT NULL, data BLOB NOT NULL, PRIMARY KEY(owner,kind));
 CREATE INDEX secrets_epoch ON secrets(epoch);
 CREATE TABLE hits(flow_id TEXT REFERENCES flows(id) ON DELETE CASCADE, id TEXT NOT NULL, seq INTEGER NOT NULL, rule_id TEXT NOT NULL, revision TEXT NOT NULL, data BLOB NOT NULL, PRIMARY KEY(flow_id,id));
 CREATE INDEX hits_by_rule ON hits(rule_id, flow_id, seq);
 CREATE TABLE versions(rule_id TEXT NOT NULL, revision TEXT NOT NULL, yaml BLOB NOT NULL, epoch TEXT NOT NULL, PRIMARY KEY(rule_id,revision));`

// Open opens or creates journal.db in dir with retention ttl and clock now.
// At most one key provider may be given; without one it uses [FileKeys] in
// [DefaultKeyDir] with epoch "1". The key directory must lie outside dir.
// Open fails on a journal with an incompatible schema or when keys are
// unavailable.
func Open(dir string, ttl time.Duration, now func() time.Time, providers ...KeyProvider) (*Store, error) {
	if dir == "" || ttl <= 0 || now == nil {
		return nil, errors.New("invalid journal directory, clock or retention")
	}
	path, err := sqlitefile.Prepare(filepath.Join(dir, "journal.db"), true)
	if err != nil {
		return nil, err
	}
	q := url.Values{"_journal_mode": {"WAL"}, "_foreign_keys": {"on"}, "_busy_timeout": {"5000"}, "_txlock": {"immediate"}}
	db, err := sql.Open(journalDriver, sqlitefile.URI(path, q))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db, path: path, ttl: ttl, now: now}
	if len(providers) > 1 {
		db.Close()
		return nil, errors.New("one journal key provider required")
	}
	if len(providers) == 1 {
		s.keys = providers[0]
	} else {
		s.keys = FileKeys{Dir: DefaultKeyDir(dir), Epoch: "1"}
	}
	if k, ok := s.keys.(*FileKeys); ok {
		if k == nil {
			db.Close()
			return nil, ErrKeyUnavailable
		}
		s.keys = *k
	}
	if s.keys == nil {
		db.Close()
		return nil, ErrKeyUnavailable
	}
	if k, ok := s.keys.(FileKeys); ok {
		if err = validateKeyDir(dir, k.Dir); err != nil {
			db.Close()
			return nil, err
		}
	}
	db.SetMaxIdleConns(1)
	if legacy, e := os.ReadDir(filepath.Join(dir, "keys")); e != nil && !errors.Is(e, os.ErrNotExist) || len(legacy) > 0 {
		db.Close()
		return nil, errors.New("move legacy journal keys outside journal directory before opening")
	}
	err = s.migrate()
	if err == nil {
		var version int
		err = s.db.QueryRow("PRAGMA user_version").Scan(&version)
		if err == nil && version == 4 {
			// Validate existing encryption keys before publishing the fingerprint key
			// or changing schema 4. A mistyped key directory must remain untouched.
			err = s.checkMigrationEncryptionKey(context.Background())
			if err == nil {
				err = s.migrateFingerprintKey()
			}
		}
	}
	if err == nil {
		err = s.initRotation(context.Background())
	}
	if err == nil {
		if k, ok := s.keys.(FileKeys); ok {
			active, e := s.activeEpoch(context.Background(), s.db)
			if e != nil {
				db.Close()
				return nil, e
			}
			k.Epoch = active
			var n int
			err = s.db.QueryRow("SELECT (SELECT count(*) FROM secrets WHERE epoch=?)+(SELECT count(*) FROM versions WHERE epoch=?)+(SELECT count(*) FROM epoch_usage WHERE epoch=?)", k.Epoch, k.Epoch, k.Epoch).Scan(&n)
			if err == nil && n == 0 {
				// A pre-existing key may have encrypted another/deleted database.
				// Never give it a fresh lifetime budget in a new journal.
				created, e := k.create()
				err = e
				seed := SealBudget
				if created {
					seed = 0
				}
				if err == nil {
					_, err = s.db.Exec("INSERT OR IGNORE INTO epoch_usage VALUES(?,?)", k.Epoch, seed)
				}
			}
		}
	}
	if err == nil {
		err = s.checkEncryptionKey(context.Background())
	}
	if err == nil {
		err = s.initFingerprintKey(context.Background())
	}
	if err == nil {
		err = s.finishFingerprintCheckpoint()
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	q = url.Values{"mode": {"ro"}, "_query_only": {"on"}, "_foreign_keys": {"on"}, "_txlock": {"deferred"}, "_busy_timeout": {"5000"}}
	s.readDB, err = sql.Open(journalDriver, sqlitefile.URI(path, q))
	if err != nil {
		db.Close()
		return nil, err
	}
	s.readDB.SetMaxOpenConns(4)
	s.readDB.SetMaxIdleConns(4)
	if err = s.readDB.Ping(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// checkMigrationEncryptionKey validates an existing journal epoch, not the
// configured next epoch that Open may still need to provision. Check the small
// lifetime ledger first so normal migrations do not scan retained ciphertext.
func (s *Store) checkMigrationEncryptionKey(ctx context.Context) error {
	var hasCiphertext bool
	if err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM secrets) OR EXISTS(SELECT 1 FROM versions)").Scan(&hasCiphertext); err != nil {
		return err
	}
	found := false
	for _, query := range []string{
		"SELECT epoch FROM epoch_usage",
		"SELECT DISTINCT epoch FROM secrets",
		"SELECT DISTINCT epoch FROM versions",
	} {
		rows, err := s.db.QueryContext(ctx, query)
		if err != nil {
			return err
		}
		var epochs []string
		for rows.Next() {
			var epoch string
			if err = rows.Scan(&epoch); err != nil {
				rows.Close()
				return err
			}
			epochs = append(epochs, epoch)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		// Release the sole SQL connection before reading a sample for each key.
		for _, epoch := range epochs {
			found = true
			key, lookupErr := s.keys.Lookup(ctx, epoch)
			if lookupErr != nil || key.ID != epoch {
				continue
			}
			if _, err = aead(key); err != nil {
				continue
			}
			if !hasCiphertext {
				return nil
			}
			matched, err := s.authenticateMigrationKey(ctx, key)
			if err != nil {
				return err
			}
			if matched {
				return nil
			}
		}
	}
	if !found {
		if err := s.checkEncryptionKey(ctx); err != nil {
			return fmt.Errorf("journal schema 4 has no recorded encryption epochs; supply an existing configured encryption key before migration: %w", err)
		}
		return nil
	}
	return fmt.Errorf("%w: no recorded journal encryption key can authenticate the journal for migration; check key_dir", ErrKeyUnavailable)
}

// authenticateMigrationKey checks one retained cell with its original AAD.
// Epochs without retained cells cannot prove ownership of a nonempty journal.
func (s *Store) authenticateMigrationKey(ctx context.Context, key Key) (bool, error) {
	var id, kind string
	var data []byte
	err := s.db.QueryRowContext(ctx, "SELECT owner,kind,data FROM secrets WHERE epoch=? LIMIT 1", key.ID).Scan(&id, &kind, &data)
	if errors.Is(err, sql.ErrNoRows) {
		var rule, revision string
		err = s.db.QueryRowContext(ctx, "SELECT rule_id,revision,yaml FROM versions WHERE epoch=? LIMIT 1", key.ID).Scan(&rule, &revision, &data)
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		id, kind = versionID(rule, revision), "rule_yaml"
	}
	if err != nil {
		return false, err
	}
	plaintext, err := unseal(key, id, kind, data)
	clear(plaintext)
	return err == nil, nil
}

func (s *Store) checkEncryptionKey(ctx context.Context) error {
	active, err := s.activeEpoch(ctx, s.db)
	if err != nil {
		return err
	}
	k, err := s.keys.Lookup(ctx, active)
	if err != nil {
		return err
	}
	_, err = aead(k)
	return err
}

func (s *Store) migrate() error {
	var version int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version == schemaVersion {
		return nil
	}
	if version == 3 {
		// Prevent pre-budget binaries from opening this journal and bypassing the
		// lifetime counters. Existing ciphertext keeps its authenticated codec v3.
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err = tx.Exec(rotationSchema); err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT OR IGNORE INTO epoch_usage SELECT epoch,? FROM (SELECT epoch FROM secrets UNION SELECT epoch FROM versions)", SealBudget); err != nil {
			return err
		}
		if _, err = tx.Exec("PRAGMA user_version = 4"); err != nil {
			return err
		}
		if err = tx.Commit(); err != nil {
			return err
		}
		version = 4
	}
	if version == 4 {
		return nil
	}
	var tables int
	if err := s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type = 'table'").Scan(&tables); err != nil {
		return err
	}
	if version != 0 || tables != 0 {
		return fmt.Errorf("journal %s has layout %d, this build reads layout %d; schema 2 needs journal-maintain --action clear-legacy --confirm-delete-plaintext; other layouts need a compatible build; no automatic reset", s.path, version, schemaVersion)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(schema); err != nil {
		return err
	}
	if _, err = tx.Exec("PRAGMA user_version = " + strconv.Itoa(schemaVersion)); err != nil {
		return err
	}
	return tx.Commit()
}

// Close closes the read and write database connections.
func (s *Store) Close() error { return errors.Join(s.readDB.Close(), s.db.Close()) }

// SetDurable explicitly confirms synchronous=FULL. All journal connections
// already enforce FULL, including nonce-budget reservations; audit hosts may
// continue calling this method after Open.
func (s *Store) SetDurable() error {
	_, err := s.db.Exec("PRAGMA synchronous=FULL")
	return err
}
func (s *Store) cutoff() int64 { return s.now().Add(-s.ttl).UnixNano() }

// DiskBytes reports the database and its write-ahead log.
func (s *Store) DiskBytes() int64 {
	var total int64
	for _, suffix := range []string{"", "-wal"} {
		if info, err := os.Stat(s.path + suffix); err == nil {
			total += info.Size()
		}
	}
	return total
}

// Prune deletes flows older than the retention TTL, with their hits and
// secrets, and rule versions no remaining flow or hit references.
func (s *Store) Prune(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "DELETE FROM flows WHERE finished<=?", s.cutoff()); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM versions WHERE NOT EXISTS (SELECT 1 FROM flows WHERE flows.revision=versions.revision) AND NOT EXISTS (SELECT 1 FROM hits WHERE hits.revision=versions.revision AND hits.rule_id=versions.rule_id)`); err != nil {
		return err
	}
	return tx.Commit()
}

// Put commits one complete exchange, its ordered occurrences and immutable rule versions.
func (s *Store) Put(ctx context.Context, r Record) error {
	if r.ID == "" {
		return errors.New("missing flow id")
	}
	if r.Finished.IsZero() {
		r.Finished = s.now()
	}
	k, err := s.reserveKey(ctx, 5+2*int64(len(r.Hits))+int64(len(r.RuleYAML)))
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	secrets := map[string]string{"path": r.Path}
	r.Path = ""
	hits := append([]Hit(nil), r.Hits...)
	r.Hits = nil
	for kind, b := range map[string]*Body{"original_request": &r.OriginalRequest, "sent_request": &r.SentRequest, "received_response": &r.ReceivedResponse, "client_response": &r.ClientResponse} {
		secrets[kind] = b.Text
		b.Text = ""
	}
	bodies, err := json.Marshal([4]Body{r.OriginalRequest, r.SentRequest, r.ReceivedResponse, r.ClientResponse})
	if err != nil {
		return err
	}
	r.OriginalRequest, r.SentRequest, r.ReceivedResponse, r.ClientResponse = Body{}, Body{}, Body{}, Body{}
	if len(r.Shadowed) > ShadowedLimit {
		r.Shadowed = r.Shadowed[:ShadowedLimit]
	}
	summary, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO flows VALUES(?,?,?,?,?,?,?,?,?,?)", r.ID, r.Finished.UnixNano(), r.Revision,
		r.Status, r.Endpoint, r.RequestBodyBytes, r.RequestProcessingNS, r.RequestFindings, summary, bodies)
	if err != nil {
		return err
	}
	for kind, value := range secrets {
		if err = s.putSecret(ctx, tx, k, r.ID, kind, value); err != nil {
			return err
		}
	}
	for id, src := range r.RuleYAML {
		encrypted, e := seal(k, versionID(id, r.Revision), "rule_yaml", []byte(src))
		if e != nil {
			return e
		}
		if _, err = tx.ExecContext(ctx, "INSERT OR IGNORE INTO versions VALUES(?,?,?,?)", id, r.Revision, encrypted, k.ID); err != nil {
			return err
		}
	}
	for i, h := range hits {
		h.FlowID = r.ID
		if h.Revision == "" {
			h.Revision = r.Revision
		}
		for field, value := range map[string]string{"original": h.Original, "path": h.Path} {
			if err = s.putSecret(ctx, tx, k, r.ID, hitKind(h.ID, field), value); err != nil {
				return err
			}
		}
		h.HasOriginal = h.Original != ""
		h.Original, h.Path = "", ""
		data, err := json.Marshal(h)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO hits VALUES(?,?,?,?,?,?)", r.ID, h.ID, i, h.RuleID, h.Revision, data); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Flow returns one retained flow with its bodies and hits in recorded order.
// Encrypted fields are decrypted only when ctx carries [WithOriginals];
// otherwise they are empty. A missing or expired flow yields
// sql.ErrNoRows.
func (s *Store) Flow(ctx context.Context, id string) (Record, error) {
	var r Record
	var summary, bodies []byte
	tx, err := s.readDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return r, err
	}
	defer tx.Rollback()
	cache := aeadCache{keys: s.keys}
	err = tx.QueryRowContext(ctx, "SELECT summary,bodies FROM flows WHERE id=? AND finished>?", id, s.cutoff()).Scan(&summary, &bodies)
	if err != nil {
		return r, err
	}
	var b [4]Body
	if err = json.Unmarshal(summary, &r); err != nil {
		return r, err
	}
	if r.ID != id {
		return Record{}, ErrCorrupt
	}
	if err = json.Unmarshal(bodies, &b); err != nil {
		return r, err
	}
	if r.Path, err = s.secret(ctx, tx, &cache, id, "path"); err != nil {
		return Record{}, err
	}
	for i, kind := range []string{"original_request", "sent_request", "received_response", "client_response"} {
		if b[i].Text, err = s.secret(ctx, tx, &cache, id, kind); err != nil {
			return Record{}, err
		}
	}
	r.OriginalRequest, r.SentRequest, r.ReceivedResponse, r.ClientResponse = b[0], b[1], b[2], b[3]
	rows, err := tx.QueryContext(ctx, "SELECT id,data FROM hits WHERE flow_id=? ORDER BY seq", id)
	if err != nil {
		return r, err
	}
	r.Hits, err = decodeHitRows(rows, id)
	if err != nil {
		return Record{}, err
	}
	for i := range r.Hits {
		if err = s.revealHit(ctx, tx, &cache, &r.Hits[i]); err != nil {
			return Record{}, err
		}
	}
	return r, nil
}

func decodeRows[T any](rows *sql.Rows) ([]T, error) {
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		var b []byte
		var t T
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(b, &t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// MaxPage bounds a single listing; callers page further with the returned cursor.
const MaxPage = 200

func pageSize(n int) int {
	if n <= 0 {
		return 20
	}
	return min(n, MaxPage)
}

// ErrCursor reports a cursor that this journal did not issue.
var ErrCursor = errors.New("invalid cursor")

// A cursor is the sort key of the last row on a page. Keyset pagination keeps
// every page equally cheap, however deep the reader scrolls.
func encodeCursor(parts ...string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strings.Join(parts, "\x00")))
}

func decodeCursor(cursor string, n int) ([]string, error) {
	b, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return nil, ErrCursor
	}
	parts := strings.Split(string(b), "\x00")
	if len(parts) != n {
		return nil, ErrCursor
	}
	return parts, nil
}

// FlowQuery filters and pages [Store.Flows]. A non-positive Limit means 20;
// larger values are capped at MaxPage. Empty filters match every flow.
type FlowQuery struct {
	Limit        int
	Cursor       string
	Status       string
	Endpoint     string
	WithFindings bool
}

// FlowPage is one page of flows. Next is the cursor of the following page,
// empty on the last one.
type FlowPage struct {
	Items []Record
	Next  string
}

// Flows lists summaries, newest first. Bodies and occurrences are not loaded.
func (s *Store) Flows(ctx context.Context, q FlowQuery) (FlowPage, error) {
	limit := pageSize(q.Limit)
	where := []string{"finished>?"}
	args := []any{s.cutoff()}
	if q.Cursor != "" {
		parts, err := decodeCursor(q.Cursor, 2)
		if err != nil {
			return FlowPage{}, err
		}
		finished, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil {
			return FlowPage{}, ErrCursor
		}
		where = append(where, "(finished<? OR (finished=? AND id<?))")
		args = append(args, finished, finished, parts[1])
	}
	if q.Status != "" {
		where = append(where, "status=?")
		args = append(args, q.Status)
	}
	if q.Endpoint != "" {
		where = append(where, "endpoint=?")
		args = append(args, q.Endpoint)
	}
	if q.WithFindings {
		where = append(where, "findings>0")
	}
	args = append(args, limit+1)
	rows, err := s.readDB.QueryContext(ctx, "SELECT summary FROM flows WHERE "+strings.Join(where, " AND ")+" ORDER BY finished DESC, id DESC LIMIT ?", args...)
	if err != nil {
		return FlowPage{}, err
	}
	items, err := decodeRows[Record](rows)
	if err != nil {
		return FlowPage{}, err
	}
	page := FlowPage{Items: items}
	if len(items) > limit {
		page.Items = items[:limit]
		last := page.Items[limit-1]
		page.Next = encodeCursor(strconv.FormatInt(last.Finished.UnixNano(), 10), last.ID)
	}
	return page, nil
}

// Facets are the distinct endpoint and status values of retained flows.
type Facets struct {
	Endpoints []string `json:"endpoints"`
	Statuses  []string `json:"statuses"`
}

// Facets returns the distinct filter values present in the retained journal.
func (s *Store) Facets(ctx context.Context) (Facets, error) {
	f := Facets{Endpoints: []string{}, Statuses: []string{}}
	tx, err := s.readDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return f, err
	}
	defer tx.Rollback()
	cut := s.cutoff()
	for _, c := range []struct {
		column string
		out    *[]string
	}{{"endpoint", &f.Endpoints}, {"status", &f.Statuses}} {
		rows, err := tx.QueryContext(ctx, "SELECT DISTINCT "+c.column+" FROM flows WHERE finished>? AND "+c.column+"<>'' ORDER BY 1", cut)
		if err != nil {
			return f, err
		}
		for rows.Next() {
			var v string
			if err = rows.Scan(&v); err != nil {
				rows.Close()
				return f, err
			}
			*c.out = append(*c.out, v)
		}
		rows.Close()
		if err = rows.Err(); err != nil {
			return f, err
		}
	}
	return f, nil
}

// RequestSizeStats aggregates request sizes, processing times and finding
// counts over the retained flows.
func (s *Store) RequestSizeStats(ctx context.Context) (RequestSizeStats, error) {
	var stats RequestSizeStats
	err := s.readDB.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(request_bytes), COALESCE(SUM(request_bytes), 0), MAX(request_bytes),
		COUNT(processing_ns), COALESCE(SUM(processing_ns), 0), MAX(processing_ns),
		COUNT(findings), COALESCE(SUM(findings), 0)
		FROM flows WHERE finished>?`, s.cutoff()).
		Scan(&stats.Requests, &stats.Measured, &stats.TotalBytes, &stats.MaxBytes,
			&stats.TimedRequests, &stats.TotalProcessingNS, &stats.MaxProcessingNS, &stats.ScannedRequests, &stats.TotalFindings)
	return stats, err
}

// HitPage is one page of hits. Next is the cursor of the following page,
// empty on the last one.
type HitPage struct {
	Items []Hit
	Next  string
}

// Hits lists one rule's occurrences, newest exchange first.
func (s *Store) Hits(ctx context.Context, rule string, limit int, cursor string) (HitPage, error) {
	tx, err := s.readDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return HitPage{}, err
	}
	defer tx.Rollback()
	cache := aeadCache{keys: s.keys}

	limit = pageSize(limit)
	where := "h.rule_id=? AND f.finished>?"
	args := []any{rule, s.cutoff()}
	if cursor != "" {
		parts, err := decodeCursor(cursor, 3)
		if err != nil {
			return HitPage{}, err
		}
		finished, e1 := strconv.ParseInt(parts[0], 10, 64)
		seq, e2 := strconv.Atoi(parts[2])
		if e1 != nil || e2 != nil {
			return HitPage{}, ErrCursor
		}
		where += " AND (f.finished<? OR (f.finished=? AND (f.id<? OR (f.id=? AND h.seq<?))))"
		args = append(args, finished, finished, parts[1], parts[1], seq)
	}
	args = append(args, limit+1)
	rows, err := tx.QueryContext(ctx, `SELECT f.finished, h.seq, h.flow_id, h.id, h.data FROM hits h JOIN flows f ON f.id=h.flow_id WHERE `+where+
		` ORDER BY f.finished DESC, f.id DESC, h.seq DESC LIMIT ?`, args...)
	if err != nil {
		return HitPage{}, err
	}
	defer rows.Close()
	page := HitPage{Items: []Hit{}}
	var lastFinished int64
	var lastSeq int
	for rows.Next() {
		var finished int64
		var seq int
		var data []byte
		var flowID, hitID string
		if err := rows.Scan(&finished, &seq, &flowID, &hitID, &data); err != nil {
			return HitPage{}, err
		}
		if len(page.Items) == limit {
			last := page.Items[limit-1]
			page.Next = encodeCursor(strconv.FormatInt(lastFinished, 10), last.FlowID, strconv.Itoa(lastSeq))
			break
		}
		var h Hit
		if err := json.Unmarshal(data, &h); err != nil {
			return HitPage{}, err
		}
		if h.FlowID != flowID || h.ID != hitID {
			return HitPage{}, ErrCorrupt
		}
		page.Items = append(page.Items, h)
		lastFinished, lastSeq = finished, seq
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return HitPage{}, err
	}
	for i := range page.Items {
		if err = s.revealHit(ctx, tx, &cache, &page.Items[i]); err != nil {
			return HitPage{}, err
		}
	}
	return page, nil
}

// RuleVersion returns the decrypted YAML source of a rule revision still
// referenced by a retained flow or hit. It returns ErrRevealRequired unless
// ctx carries [WithOriginals].
func (s *Store) RuleVersion(ctx context.Context, id, rev string) (string, error) {
	if !disclose(ctx) {
		return "", ErrRevealRequired
	}
	var data []byte
	var epoch string
	err := s.readDB.QueryRowContext(ctx, `SELECT yaml,epoch FROM versions v WHERE rule_id=? AND revision=? AND (EXISTS(SELECT 1 FROM flows WHERE revision=v.revision AND finished>?) OR EXISTS(SELECT 1 FROM hits h JOIN flows f ON f.id=h.flow_id WHERE h.rule_id=v.rule_id AND h.revision=v.revision AND f.finished>?))`, id, rev, s.cutoff(), s.cutoff()).Scan(&data, &epoch)
	if err != nil {
		return "", err
	}
	k, err := s.keys.Lookup(ctx, epoch)
	if err != nil || k.ID != epoch {
		return "", ErrKeyUnavailable
	}
	p, err := unseal(k, versionID(id, rev), "rule_yaml", data)
	return string(p), err
}

// Rules lists every rule with a retained hit or rule version, ordered by
// ID, with its latest revision, hit count and most recent hit. Catalog
// attributes are left empty.
func (s *Store) Rules(ctx context.Context) ([]Rule, error) {
	rows, err := s.readDB.QueryContext(ctx, `WITH live AS (SELECT id,revision,finished FROM flows WHERE finished>?),
 catalog AS (SELECT v.rule_id, v.revision,MAX(f.finished) AS t FROM versions v JOIN live f USING(revision) GROUP BY v.rule_id,v.revision),
 ids AS (SELECT rule_id FROM catalog UNION SELECT rule_id FROM hits JOIN live ON hits.flow_id=live.id),
 ranked AS (SELECT h.rule_id,h.revision,h.flow_id,h.id,f.finished,COUNT(*) OVER (PARTITION BY h.rule_id) n,ROW_NUMBER() OVER(PARTITION BY h.rule_id ORDER BY f.finished DESC,f.id DESC,h.seq DESC) pos FROM hits h JOIN live f ON f.id=h.flow_id)
 SELECT ids.rule_id,COALESCE((SELECT revision FROM catalog c WHERE c.rule_id=ids.rule_id ORDER BY t DESC,revision DESC LIMIT 1),r.revision,''),COALESCE(r.n,0),COALESCE(r.flow_id,''),COALESCE(r.id,''),COALESCE(r.finished,0) FROM ids LEFT JOIN ranked r ON ids.rule_id=r.rule_id AND r.pos=1 ORDER BY ids.rule_id`, s.cutoff())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Rule{}
	for rows.Next() {
		var r Rule
		var seen int64
		if err := rows.Scan(&r.ID, &r.Revision, &r.Count, &r.LastFlow, &r.LastHit, &seen); err != nil {
			return nil, err
		}
		if seen > 0 {
			t := time.Unix(0, seen).UTC()
			r.LastSeen = &t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func decodeHitRows(rows *sql.Rows, flow string) ([]Hit, error) {
	defer rows.Close()
	out := []Hit{}
	for rows.Next() {
		var id string
		var data []byte
		var h Hit
		if err := rows.Scan(&id, &data); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(data, &h); err != nil {
			return nil, err
		}
		if h.ID != id || h.FlowID != flow {
			return nil, ErrCorrupt
		}
		out = append(out, h)
	}
	return out, rows.Err()
}
