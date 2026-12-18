package policystore

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/andreeyka/llm-guard/console/internal/sqlitefile"
)

// ExportFormat names the portable backup document.
const ExportFormat = "llm-guard-policy"

// MaxImportBytes bounds an imported backup.
const MaxImportBytes = 8 << 20

// Store errors.
var (
	ErrConflict = errors.New("policy version conflict")
	ErrCorrupt  = errors.New("stored policy state is corrupt")
)

// ConflictError reports a failed compare-and-swap.
type ConflictError struct {
	Expected, Current int64
}

// Error reports the expected and current versions.
func (e *ConflictError) Error() string {
	return fmt.Sprintf("policy version conflict: expected %d, current %d", e.Expected, e.Current)
}

// Is makes errors.Is(err, ErrConflict) true.
func (e *ConflictError) Is(target error) bool { return target == ErrConflict }

// PolicyState is the current stored runtime policy with its version and
// update timestamp.
type PolicyState struct {
	Version   int64         `json:"version"`
	UpdatedAt time.Time     `json:"updated_at"`
	Policy    RuntimePolicy `json:"policy"`
}

// Store keeps the current runtime policy as a single row in SQLite.
type Store struct {
	db   *sql.DB
	now  func() time.Time
	seed *RuntimePolicy
}

// Option configures Open.
type Option func(*Store)

// WithClock replaces time.Now for state timestamps and exports.
func WithClock(now func() time.Time) Option { return func(s *Store) { s.now = now } }

// WithSeedPolicy replaces DefaultPolicy as version 1 of an empty database
// (for example to subscribe the bootstrap rule-sets). It has no effect on a
// database that already has a policy_state row; the seed must pass Validate.
func WithSeedPolicy(p RuntimePolicy) Option {
	return func(s *Store) {
		seed := p.Clone()
		s.seed = &seed
	}
}

const schema = `
CREATE TABLE IF NOT EXISTS policy_state (
	id         INTEGER PRIMARY KEY CHECK (id = 1),
	version    INTEGER NOT NULL,
	updated_at TEXT    NOT NULL,
	policy     TEXT    NOT NULL
);
`

// Open opens (or creates) the policy database with WAL journaling, foreign
// keys, busy_timeout=5000 and immediate write transactions, rejects pre-v2
// schemas, and seeds version 1 with DefaultPolicy when empty.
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
	if err := s.rejectLegacyV1Schema(ctx); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("policystore: schema: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("policystore: %w", err)
	}
	defer tx.Rollback()

	_, _, err = s.loadRow(ctx, tx)
	if err == nil {
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	seed := DefaultPolicy()
	if s.seed != nil {
		seed = s.seed.Clone()
		normalize(&seed)
		if err := Validate(seed); err != nil {
			return err
		}
	}
	data, err := canonical(seed)
	if err != nil {
		return err
	}
	updatedAt := s.now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO policy_state (id, version, updated_at, policy) VALUES (1, 1, ?, ?)`,
		updatedAt, string(data),
	); err != nil {
		return fmt.Errorf("policystore: seed policy_state: %w", err)
	}
	return tx.Commit()
}

func (s *Store) rejectLegacyV1Schema(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name IN ('policy_revisions', 'policy_state')`)
	if err != nil {
		return fmt.Errorf("policystore: inspect schema: %w", err)
	}
	defer rows.Close()

	var hasRevisions, hasState bool
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return fmt.Errorf("policystore: inspect schema: %w", err)
		}
		switch name {
		case "policy_revisions":
			hasRevisions = true
		case "policy_state":
			hasState = true
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("policystore: inspect schema: %w", err)
	}
	if hasRevisions && !hasState {
		return fmt.Errorf("policystore: unsupported legacy v1 database schema (found policy_revisions without policy_state); remove the old policy.db file so it recreates with schema v%d", SchemaVersion)
	}
	return nil
}

type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func (s *Store) loadRow(ctx context.Context, q querier) (PolicyState, []byte, error) {
	var (
		state      PolicyState
		updatedStr string
		rawPolicy  string
	)
	err := q.QueryRowContext(ctx, `SELECT version, updated_at, policy FROM policy_state WHERE id = 1`).
		Scan(&state.Version, &updatedStr, &rawPolicy)
	if err != nil {
		return PolicyState{}, nil, err
	}
	if state.Version < 1 {
		return PolicyState{}, nil, fmt.Errorf("%w: invalid version %d", ErrCorrupt, state.Version)
	}
	t, err := time.Parse(time.RFC3339Nano, updatedStr)
	if err != nil {
		return PolicyState{}, nil, fmt.Errorf("%w: updated_at: %v", ErrCorrupt, err)
	}
	state.UpdatedAt = t
	rawBytes := []byte(rawPolicy)
	if err := json.Unmarshal(rawBytes, &state.Policy); err != nil {
		return PolicyState{}, nil, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	if state.Policy.SchemaVersion != SchemaVersion {
		return PolicyState{}, nil, fmt.Errorf("policystore: unsupported schema_version %d in policy.db (want %d); remove the old policy.db file so it recreates cleanly", state.Policy.SchemaVersion, SchemaVersion)
	}
	return state, rawBytes, nil
}

func (s *Store) load(ctx context.Context, q querier) (PolicyState, []byte, error) {
	state, rawBytes, err := s.loadRow(ctx, q)
	if errors.Is(err, sql.ErrNoRows) {
		return PolicyState{}, nil, fmt.Errorf("%w: missing policy_state row", ErrCorrupt)
	}
	return state, rawBytes, err
}

// Current returns the stored policy state.
func (s *Store) Current(ctx context.Context) (PolicyState, error) {
	state, _, err := s.load(ctx, s.db)
	return state, err
}

// Update applies fn to a copy of the current policy and persists the result
// when the stored version still equals expectedVersion (otherwise returning a
// *ConflictError matching ErrConflict). The resulting policy must pass
// Validate. A no-op update leaves Version and UpdatedAt unchanged.
func (s *Store) Update(ctx context.Context, expectedVersion int64, fn func(*RuntimePolicy) error) (PolicyState, error) {
	tx, err := s.db.BeginTx(ctx, nil) // BEGIN IMMEDIATE: holds the write lock
	if err != nil {
		return PolicyState{}, fmt.Errorf("policystore: %w", err)
	}
	defer tx.Rollback()

	head, headBytes, err := s.load(ctx, tx)
	if err != nil {
		return PolicyState{}, err
	}
	if expectedVersion != head.Version {
		return PolicyState{}, &ConflictError{Expected: expectedVersion, Current: head.Version}
	}
	next := head.Policy.Clone()
	if err := fn(&next); err != nil {
		return PolicyState{}, err
	}
	normalize(&next)
	if err := Validate(next); err != nil {
		return PolicyState{}, err
	}
	nextBytes, err := canonical(next)
	if err != nil {
		return PolicyState{}, err
	}
	if bytes.Equal(nextBytes, headBytes) {
		return head, nil
	}

	nextState := PolicyState{
		Version:   head.Version + 1,
		UpdatedAt: s.now().UTC(),
		Policy:    next,
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE policy_state SET version = ?, updated_at = ?, policy = ? WHERE id = 1 AND version = ?`,
		nextState.Version, nextState.UpdatedAt.Format(time.RFC3339Nano), string(nextBytes), head.Version,
	)
	if err != nil {
		return PolicyState{}, fmt.Errorf("policystore: update state: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return PolicyState{}, fmt.Errorf("policystore: update state rows: %w", err)
	} else if n != 1 {
		return PolicyState{}, fmt.Errorf("%w: expected 1 row updated, got %d", ErrCorrupt, n)
	}
	if err := tx.Commit(); err != nil {
		return PolicyState{}, fmt.Errorf("policystore: commit: %w", err)
	}
	return nextState, nil
}

// ExportDocument is the portable backup of a policy.
type ExportDocument struct {
	Format        string        `json:"format" yaml:"format"`
	SchemaVersion int           `json:"schema_version" yaml:"schema_version"`
	Version       int64         `json:"version,omitempty" yaml:"version,omitempty"`
	ExportedAt    time.Time     `json:"exported_at" yaml:"exported_at"`
	Policy        RuntimePolicy `json:"policy" yaml:"policy"`
}

// Export renders the current policy as a 2-space indented YAML ExportDocument.
func (s *Store) Export(ctx context.Context) ([]byte, error) {
	head, err := s.Current(ctx)
	if err != nil {
		return nil, err
	}
	doc := ExportDocument{
		Format:        ExportFormat,
		SchemaVersion: SchemaVersion,
		Version:       head.Version,
		ExportedAt:    s.now().UTC(),
		Policy:        head.Policy,
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeImport strictly reads a v2 backup: an ExportDocument or a bare
// RuntimePolicy, as YAML or JSON, without unknown fields.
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

// Import replaces the stored policy with a validated v2 backup (see
// DecodeImport) under the same compare-and-swap as Update.
func (s *Store) Import(ctx context.Context, expectedVersion int64, data []byte) (PolicyState, error) {
	p, err := DecodeImport(data)
	if err != nil {
		return PolicyState{}, err
	}
	return s.Update(ctx, expectedVersion, func(cur *RuntimePolicy) error {
		*cur = p.Clone()
		return nil
	})
}
