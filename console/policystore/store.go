package policystore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/andreeyka/llm-guard/console/internal/sqlitefile"
)

// Revision kinds.
const (
	KindSeed     = "seed"
	KindUpdate   = "update"
	KindRollback = "rollback"
	KindImport   = "import"
	KindTTL      = "ttl"
)

// Actors of system revisions.
const (
	ActorSeed = "system:seed"
	ActorTTL  = "system:ttl"
)

// ExportFormat names the portable backup document.
const ExportFormat = "llm-guard-policy"

// MaxImportBytes bounds an imported backup.
const MaxImportBytes = 8 << 20

// Store errors.
var (
	ErrConflict = errors.New("policy revision conflict")
	ErrNotFound = errors.New("policy revision not found")
	ErrCorrupt  = errors.New("stored policy revision is corrupt")
)

// ConflictError reports a failed compare-and-swap.
type ConflictError struct {
	Expected, Current int64
}

func (e *ConflictError) Error() string {
	return fmt.Sprintf("policy revision conflict: expected %d, current %d", e.Expected, e.Current)
}

// Is makes errors.Is(err, ErrConflict) true.
func (e *ConflictError) Is(target error) bool { return target == ErrConflict }

// RevisionSummary is the audit metadata of one immutable revision.
type RevisionSummary struct {
	Rev       int64     `json:"rev"`
	ParentRev int64     `json:"parent_rev,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	Actor     string    `json:"actor"`
	Reason    string    `json:"reason,omitempty"`
	Kind      string    `json:"kind"`
	SourceRev int64     `json:"source_rev,omitempty"` // the restored revision of a rollback
	Digest    string    `json:"digest"`
}

// RevisionRecord is one revision with its policy.
type RevisionRecord struct {
	RevisionSummary
	Policy RuntimePolicy `json:"policy"`
}

// Store keeps the runtime policy as immutable revisions in SQLite.
type Store struct {
	db   *sql.DB
	now  func() time.Time
	seed *RuntimePolicy
}

// Option configures Open.
type Option func(*Store)

// WithClock replaces time.Now for revision timestamps.
func WithClock(now func() time.Time) Option { return func(s *Store) { s.now = now } }

// WithSeedPolicy replaces DefaultPolicy as revision 1 of an empty database
// (for example to subscribe the bootstrap rule-sets). It has no effect on a
// database that already has revisions; the seed must pass Validate.
func WithSeedPolicy(p RuntimePolicy) Option {
	return func(s *Store) {
		seed := p.Clone()
		s.seed = &seed
	}
}

const schema = `
CREATE TABLE IF NOT EXISTS policy_revisions (
	rev        INTEGER PRIMARY KEY,
	parent_rev INTEGER REFERENCES policy_revisions(rev),
	created_at TEXT    NOT NULL,
	actor      TEXT    NOT NULL,
	reason     TEXT    NOT NULL DEFAULT '',
	kind       TEXT    NOT NULL,
	source_rev INTEGER REFERENCES policy_revisions(rev),
	digest     TEXT    NOT NULL,
	policy     TEXT    NOT NULL
);
CREATE TABLE IF NOT EXISTS policy_head (
	id  INTEGER PRIMARY KEY CHECK (id = 1),
	rev INTEGER NOT NULL REFERENCES policy_revisions(rev)
);
CREATE TRIGGER IF NOT EXISTS policy_revisions_no_update BEFORE UPDATE ON policy_revisions
BEGIN SELECT RAISE(ABORT, 'policy revisions are immutable'); END;
CREATE TRIGGER IF NOT EXISTS policy_revisions_no_delete BEFORE DELETE ON policy_revisions
BEGIN SELECT RAISE(ABORT, 'policy revisions are immutable'); END;
`

// Open opens (or creates) the policy database with WAL journaling, foreign
// keys, busy_timeout=5000 and immediate write transactions, and seeds
// revision 1 with DefaultPolicy when it is empty.
func Open(dbPath string, opts ...Option) (*Store, error) {
	abs, err := sqlitefile.Prepare(dbPath, false)
	if err != nil {
		return nil, fmt.Errorf("policystore: %w", err)
	}
	q := url.Values{}
	q.Set("_journal_mode", "WAL")
	q.Set("_foreign_keys", "on")
	q.Set("_busy_timeout", "5000")
	q.Set("_txlock", "immediate")
	db, err := sql.Open(sqlitefile.Driver, sqlitefile.URI(abs, q))
	if err != nil {
		return nil, fmt.Errorf("policystore: %w", err)
	}
	s := &Store{db: db, now: time.Now}
	for _, o := range opts {
		o(s)
	}
	if err := s.init(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

func (s *Store) init(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("policystore: schema: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("policystore: %w", err)
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM policy_head`).Scan(&n); err != nil {
		return fmt.Errorf("policystore: %w", err)
	}
	if n > 0 {
		return nil
	}
	seed := DefaultPolicy()
	if s.seed != nil {
		seed = s.seed.Clone()
		normalize(&seed)
		if err := Validate(seed); err != nil {
			return err
		}
	}
	if _, err := s.insert(ctx, tx, 0, ActorSeed, "initial policy", KindSeed, 0, seed); err != nil {
		return err
	}
	return tx.Commit()
}

// digest is the hex SHA-256 of a canonical policy encoding.
func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// insert stores a new revision parent+1 and moves the head to it.
func (s *Store) insert(ctx context.Context, tx *sql.Tx, parent int64, actor, reason, kind string, source int64, p RuntimePolicy) (RevisionRecord, error) {
	data, err := canonical(p)
	if err != nil {
		return RevisionRecord{}, err
	}
	rec := RevisionRecord{
		RevisionSummary: RevisionSummary{
			Rev: parent + 1, ParentRev: parent, CreatedAt: s.now().UTC(), Actor: actor, Reason: reason,
			Kind: kind, SourceRev: source, Digest: digest(data),
		},
		Policy: p,
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO policy_revisions (rev, parent_rev, created_at, actor, reason, kind, source_rev, digest, policy) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.Rev, nullable(parent), rec.CreatedAt.Format(time.RFC3339Nano), actor, reason, kind, nullable(source), rec.Digest, string(data),
	); err != nil {
		return RevisionRecord{}, fmt.Errorf("policystore: insert revision: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO policy_head (id, rev) VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET rev = excluded.rev`, rec.Rev); err != nil {
		return RevisionRecord{}, fmt.Errorf("policystore: move head: %w", err)
	}
	return rec, nil
}

func nullable(v int64) any {
	if v == 0 {
		return nil
	}
	return v
}

type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

const revisionColumns = `rev, COALESCE(parent_rev, 0), created_at, actor, reason, kind, COALESCE(source_rev, 0), digest`

func scanSummary(row interface{ Scan(...any) error }, extra ...any) (RevisionSummary, error) {
	var (
		sum     RevisionSummary
		created string
	)
	dest := append([]any{&sum.Rev, &sum.ParentRev, &created, &sum.Actor, &sum.Reason, &sum.Kind, &sum.SourceRev, &sum.Digest}, extra...)
	if err := row.Scan(dest...); err != nil {
		return RevisionSummary{}, err
	}
	t, err := time.Parse(time.RFC3339Nano, created)
	if err != nil {
		return RevisionSummary{}, fmt.Errorf("%w: rev %d created_at: %v", ErrCorrupt, sum.Rev, err)
	}
	sum.CreatedAt = t
	return sum, nil
}

func (s *Store) load(ctx context.Context, q querier, query string, args ...any) (RevisionRecord, error) {
	var data string
	sum, err := scanSummary(q.QueryRowContext(ctx, query, args...), &data)
	if errors.Is(err, sql.ErrNoRows) {
		return RevisionRecord{}, ErrNotFound
	}
	if err != nil {
		return RevisionRecord{}, err
	}
	if digest([]byte(data)) != sum.Digest {
		return RevisionRecord{}, fmt.Errorf("%w: rev %d digest mismatch", ErrCorrupt, sum.Rev)
	}
	var p RuntimePolicy
	if err := json.Unmarshal([]byte(data), &p); err != nil {
		return RevisionRecord{}, fmt.Errorf("%w: rev %d: %v", ErrCorrupt, sum.Rev, err)
	}
	normalizeLegacySecurity(&p)
	return RevisionRecord{RevisionSummary: sum, Policy: p}, nil
}

const headQuery = `SELECT ` + revisionColumns + `, policy FROM policy_revisions WHERE rev = (SELECT rev FROM policy_head WHERE id = 1)`

// Current returns the head revision.
func (s *Store) Current(ctx context.Context) (RevisionRecord, error) {
	return s.load(ctx, s.db, headQuery)
}

// GetRevision returns one revision.
func (s *Store) GetRevision(ctx context.Context, rev int64) (RevisionRecord, error) {
	rec, err := s.load(ctx, s.db, `SELECT `+revisionColumns+`, policy FROM policy_revisions WHERE rev = ?`, rev)
	if errors.Is(err, ErrNotFound) {
		return RevisionRecord{}, fmt.Errorf("%w: %d", ErrNotFound, rev)
	}
	return rec, err
}

// ListRevisions returns revision summaries, newest first, and the total
// number of revisions. limit defaults to 50 and is capped at 500.
func (s *Store) ListRevisions(ctx context.Context, limit, offset int) ([]RevisionSummary, int, error) {
	if limit <= 0 {
		limit = 50
	}
	limit = min(limit, 500)
	offset = max(offset, 0)
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM policy_revisions`).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+revisionColumns+` FROM policy_revisions ORDER BY rev DESC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []RevisionSummary{}
	for rows.Next() {
		sum, err := scanSummary(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, sum)
	}
	return out, total, rows.Err()
}

// write runs one compare-and-swap transaction. expected < 0 skips the
// check (system revisions). mutate returns the next policy, or ok=false to
// leave the head unchanged. A policy identical to the head creates no
// revision and returns the head.
func (s *Store) write(ctx context.Context, expected int64, actor string, reason *string, kind string, mutate func(tx *sql.Tx, head RevisionRecord) (next RuntimePolicy, source int64, ok bool, err error)) (RevisionRecord, bool, error) {
	if strings.TrimSpace(actor) == "" {
		return RevisionRecord{}, false, errors.New("policystore: actor is required")
	}
	tx, err := s.db.BeginTx(ctx, nil) // BEGIN IMMEDIATE: holds the write lock
	if err != nil {
		return RevisionRecord{}, false, fmt.Errorf("policystore: %w", err)
	}
	defer tx.Rollback()
	head, err := s.load(ctx, tx, headQuery)
	if err != nil {
		return RevisionRecord{}, false, err
	}
	if expected >= 0 && expected != head.Rev {
		return RevisionRecord{}, false, &ConflictError{Expected: expected, Current: head.Rev}
	}
	next, source, ok, err := mutate(tx, head)
	if err != nil {
		return RevisionRecord{}, false, err
	}
	if !ok {
		return head, false, nil
	}
	normalize(&next)
	if err := Validate(next); err != nil {
		return RevisionRecord{}, false, err
	}
	data, err := canonical(next)
	if err != nil {
		return RevisionRecord{}, false, err
	}
	if digest(data) == head.Digest {
		return head, false, nil
	}
	rec, err := s.insert(ctx, tx, head.Rev, actor, *reason, kind, source, next)
	if err != nil {
		return RevisionRecord{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return RevisionRecord{}, false, fmt.Errorf("policystore: commit: %w", err)
	}
	return rec, true, nil
}

// Update applies fn to a copy of the head policy and stores the result as a
// new revision when the head is still expectedRev (otherwise a
// *ConflictError, matching ErrConflict). The result must pass Validate. An
// update that changes nothing returns the head without a new revision.
func (s *Store) Update(ctx context.Context, expectedRev int64, actor, reason string, fn func(*RuntimePolicy) error) (RevisionRecord, error) {
	rec, _, err := s.write(ctx, expectedRev, actor, &reason, KindUpdate, func(_ *sql.Tx, head RevisionRecord) (RuntimePolicy, int64, bool, error) {
		p := head.Policy.Clone()
		if err := fn(&p); err != nil {
			return RuntimePolicy{}, 0, false, err
		}
		return p, 0, true, nil
	})
	return rec, err
}

// Rollback restores the policy of targetRev as a new revision (history is
// never rewritten). The restored policy must still pass Validate.
func (s *Store) Rollback(ctx context.Context, expectedRev, targetRev int64, actor, reason string) (RevisionRecord, error) {
	rec, _, err := s.write(ctx, expectedRev, actor, &reason, KindRollback, func(tx *sql.Tx, _ RevisionRecord) (RuntimePolicy, int64, bool, error) {
		target, err := s.load(ctx, tx, `SELECT `+revisionColumns+`, policy FROM policy_revisions WHERE rev = ?`, targetRev)
		if errors.Is(err, ErrNotFound) {
			return RuntimePolicy{}, 0, false, fmt.Errorf("%w: %d", ErrNotFound, targetRev)
		}
		if err != nil {
			return RuntimePolicy{}, 0, false, err
		}
		return target.Policy, target.Rev, true, nil
	})
	return rec, err
}

// ExportDocument is the portable backup of a policy.
type ExportDocument struct {
	Format        string        `json:"format" yaml:"format"`
	SchemaVersion int           `json:"schema_version" yaml:"schema_version"`
	ExportedAt    time.Time     `json:"exported_at" yaml:"exported_at"`
	Revision      int64         `json:"revision,omitempty" yaml:"revision,omitempty"`
	Digest        string        `json:"digest,omitempty" yaml:"digest,omitempty"`
	Policy        RuntimePolicy `json:"policy" yaml:"policy"`
}

// Export renders the head policy as an indented JSON ExportDocument.
func (s *Store) Export(ctx context.Context) ([]byte, error) {
	head, err := s.Current(ctx)
	if err != nil {
		return nil, err
	}
	doc := ExportDocument{
		Format: ExportFormat, SchemaVersion: SchemaVersion, ExportedAt: s.now().UTC(),
		Revision: head.Rev, Digest: head.Digest, Policy: head.Policy,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeImport strictly reads a backup: an ExportDocument or a bare
// RuntimePolicy, as JSON or YAML, without unknown fields.
func DecodeImport(data []byte) (RuntimePolicy, error) {
	if len(data) > MaxImportBytes {
		return RuntimePolicy{}, fmt.Errorf("%w: import exceeds %d bytes", ErrInvalidPolicy, MaxImportBytes)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return RuntimePolicy{}, fmt.Errorf("%w: empty import", ErrInvalidPolicy)
	}
	isJSON := trimmed[0] == '{'
	envelope, err := hasTopLevelKey(trimmed, isJSON, "policy")
	if err != nil {
		return RuntimePolicy{}, fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
	}
	var p RuntimePolicy
	if envelope {
		var doc ExportDocument
		if err := decodeStrict(trimmed, isJSON, &doc); err != nil {
			return RuntimePolicy{}, fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
		}
		if doc.Format != ExportFormat {
			return RuntimePolicy{}, fmt.Errorf("%w: format %q is not %q", ErrInvalidPolicy, doc.Format, ExportFormat)
		}
		if doc.SchemaVersion != SchemaVersion {
			return RuntimePolicy{}, fmt.Errorf("%w: schema_version %d is not supported", ErrInvalidPolicy, doc.SchemaVersion)
		}
		p = doc.Policy
	} else if err := decodeStrict(trimmed, isJSON, &p); err != nil {
		return RuntimePolicy{}, fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
	}
	normalize(&p)
	normalizeLegacySecurity(&p)
	return p, Validate(p)
}

func hasTopLevelKey(data []byte, isJSON bool, key string) (bool, error) {
	if isJSON {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(data, &m); err != nil {
			return false, err
		}
		_, ok := m[key]
		return ok, nil
	}
	var node yaml.Node
	if err := yaml.Unmarshal(data, &node); err != nil {
		return false, err
	}
	if len(node.Content) != 1 || node.Content[0].Kind != yaml.MappingNode {
		return false, errors.New("expected a YAML mapping")
	}
	for i := 0; i+1 < len(node.Content[0].Content); i += 2 {
		if node.Content[0].Content[i].Value == key {
			return true, nil
		}
	}
	return false, nil
}

func decodeStrict(data []byte, isJSON bool, out any) error {
	if isJSON {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(out); err != nil {
			return err
		}
		if _, err := dec.Token(); !errors.Is(err, io.EOF) {
			return errors.New("trailing data after JSON document")
		}
		return nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		return err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing YAML document")
	}
	return nil
}

// Import replaces the policy with a validated backup (see DecodeImport) as
// a new revision, under the same compare-and-swap as Update.
func (s *Store) Import(ctx context.Context, expectedRev int64, data []byte, actor, reason string) (RevisionRecord, error) {
	p, err := DecodeImport(data)
	if err != nil {
		return RevisionRecord{}, err
	}
	rec, _, err := s.write(ctx, expectedRev, actor, &reason, KindImport, func(*sql.Tx, RevisionRecord) (RuntimePolicy, int64, bool, error) {
		return p, 0, true, nil
	})
	return rec, err
}

// ExpireDue reverts every expired temporary setting (global mode, group
// and rule overrides) of the head policy as one audited revision by
// ActorTTL. It returns nil when nothing has expired.
func (s *Store) ExpireDue(ctx context.Context, now time.Time) (*RevisionRecord, error) {
	var reason string
	rec, created, err := s.write(ctx, -1, ActorTTL, &reason, KindTTL, func(_ *sql.Tx, head RevisionRecord) (RuntimePolicy, int64, bool, error) {
		p := head.Policy.Clone()
		reverted := expire(&p, now)
		reason = "expired: " + strings.Join(reverted, ", ")
		return p, 0, len(reverted) > 0, nil
	})
	if err != nil || !created {
		return nil, err
	}
	return &rec, nil
}
