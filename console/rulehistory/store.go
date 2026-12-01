// Package rulehistory records every change of the running rule catalog: what
// changed, when and what triggered it. It keeps its own database, apart from
// the journal, so a journal reset or retention never erases it.
package rulehistory

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/andreeyka/llm-guard/console/internal/sqlitefile"

	"github.com/andreeyka/llm-guard/engine/rules"
)

// MaxEvents bounds the history; the oldest events go first.
const MaxEvents = 20000

// ExceptionsID is reserved for the catalog-wide list. Every rule has a nonempty ID.
const ExceptionsID = ""

const schemaVersion = 3

const schemaV1 = `
CREATE TABLE IF NOT EXISTS state(rule_id TEXT PRIMARY KEY, yaml TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, trigger TEXT NOT NULL,
  rule_id TEXT NOT NULL, change TEXT NOT NULL, before TEXT NOT NULL, after TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_rule ON events(rule_id, seq DESC);
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);`

const migrateV1ToV2 = `
ALTER TABLE events ADD COLUMN actor TEXT NOT NULL DEFAULT '';
ALTER TABLE events ADD COLUMN reason TEXT NOT NULL DEFAULT '';
ALTER TABLE events ADD COLUMN remote TEXT NOT NULL DEFAULT '';
ALTER TABLE events ADD COLUMN before_expires DATETIME;
ALTER TABLE events ADD COLUMN after_expires DATETIME;
ALTER TABLE state ADD COLUMN expires DATETIME;`

// migrateV2ToV3 separates the verified identity of a change from the caller's
// label (Actor), and records the audit ID and operation of console changes.
const migrateV2ToV3 = `
ALTER TABLE events ADD COLUMN principal TEXT NOT NULL DEFAULT '';
ALTER TABLE events ADD COLUMN audit_id TEXT NOT NULL DEFAULT '';
ALTER TABLE events ADD COLUMN operation TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS events_principal ON events(principal, seq DESC);`

// Attribution describes the source of a catalog change.
type Attribution struct {
	Failed                    bool // rejection does not change the effective baseline
	BundleBefore, BundleAfter string
	// Actor is a caller-supplied label and never an authenticated identity.
	Actor string
	// Principal is the identity authentication verified ("model:subject");
	// empty for changes without one, such as file reloads.
	Principal string
	// AuditID and Operation tie the change to the console operation.
	AuditID, Operation string
	Reason             string
	Remote             string
	// Expires holds the active console override deadlines for the entire catalog.
	Expires map[string]time.Time
	// ExceptionsYAML is the effective exception list, empty when none are configured.
	ExceptionsYAML string
}

type Store struct{ db *sql.DB }

// Event is one rule change. Before is empty for an added rule, After for a removed one.
type Event struct {
	Seq           int64      `json:"seq"`
	At            time.Time  `json:"at"`
	Trigger       string     `json:"trigger"`
	Actor         string     `json:"actor"`
	Principal     string     `json:"principal,omitempty"`
	AuditID       string     `json:"audit_id,omitempty"`
	Operation     string     `json:"operation,omitempty"`
	Reason        string     `json:"reason"`
	Remote        string     `json:"remote"`
	Rule          string     `json:"rule"`
	Target        string     `json:"target,omitempty"`
	Change        string     `json:"change"`
	Before        string     `json:"before"`
	After         string     `json:"after"`
	BeforeExpires *time.Time `json:"before_expires,omitempty"`
	AfterExpires  *time.Time `json:"after_expires,omitempty"`
	BeforeVersion string     `json:"before_version,omitempty"`
	AfterVersion  string     `json:"after_version,omitempty"`
}

func Open(path string) (*Store, error) {
	abs, err := sqlitefile.Prepare(path, false)
	if err != nil {
		return nil, err
	}
	q := url.Values{"_journal_mode": {"WAL"}, "_busy_timeout": {"2500"}, "_txlock": {"immediate"}}
	db, err := sql.Open(sqlitefile.Driver, sqlitefile.URI(abs, q))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := migrate(db); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db}, nil
}

func migrate(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err := tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	switch version {
	case 0:
		if _, err := tx.Exec(schemaV1); err != nil {
			return err
		}
		fallthrough
	case 1:
		if _, err := tx.Exec(migrateV1ToV2); err != nil {
			return err
		}
		fallthrough
	case 2:
		if _, err := tx.Exec(migrateV2ToV3); err != nil {
			return err
		}
		if _, err := tx.Exec("PRAGMA user_version = " + strconv.Itoa(schemaVersion)); err != nil {
			return err
		}
	case schemaVersion:
	default:
		return errors.New("rule history was written by a newer version")
	}
	return tx.Commit()
}

func (s *Store) Close() error { return s.db.Close() }

// Record compares rules with the last recorded state and stores one event per
// added, changed or removed rule. The first call only records the baseline.
func (s *Store) Record(ctx context.Context, at time.Time, trigger string, rules map[string]string, details ...Attribution) (int, error) {
	var source Attribution
	switch len(details) {
	case 0:
	case 1:
		source = details[0]
	default:
		return 0, errors.New("rule history expects at most one attribution per catalog change")
	}
	if source.ExceptionsYAML != "" {
		state := make(map[string]string, len(rules)+1)
		maps.Copy(state, rules)
		state[ExceptionsID] = source.ExceptionsYAML
		rules = state
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var started int
	if err = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM meta WHERE key='baseline'").Scan(&started); err != nil {
		return 0, err
	}
	type ruleState struct {
		yaml    string
		expires sql.NullTime
	}
	state := map[string]ruleState{}
	rows, err := tx.QueryContext(ctx, "SELECT rule_id, yaml, expires FROM state")
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var id string
		var rule ruleState
		if err = rows.Scan(&id, &rule.yaml, &rule.expires); err != nil {
			rows.Close()
			return 0, err
		}
		state[id] = rule
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return 0, err
	}
	type change struct {
		id, kind      string
		before, after ruleState
	}
	var changes []change
	for _, id := range slices.Sorted(maps.Keys(rules)) {
		deadline := source.Expires[id]
		current := ruleState{yaml: rules[id], expires: sql.NullTime{Time: deadline.UTC(), Valid: !deadline.IsZero()}}
		if was, ok := state[id]; !ok {
			changes = append(changes, change{id, "added", ruleState{}, current})
		} else if was.yaml != current.yaml || !was.expires.Time.Equal(current.expires.Time) {
			changes = append(changes, change{id, "changed", was, current})
		}
	}
	for _, id := range slices.Sorted(maps.Keys(state)) {
		if _, ok := rules[id]; !ok {
			changes = append(changes, change{id, "removed", state[id], ruleState{}})
		}
	}
	events := changes
	if source.BundleAfter != "" {
		// Releases are events only. The state table tracks effective rule YAML.
		events = append(events, change{kind: "bundle", before: ruleState{yaml: source.BundleBefore}, after: ruleState{yaml: source.BundleAfter}})
	}
	if source.Failed {
		if len(events) == 0 {
			events = append(events, change{})
		}
		for i := range events {
			events[i].kind = "failed"
		}
	}
	if started > 0 {
		for _, c := range events {
			if _, err = tx.ExecContext(ctx, `INSERT INTO events
				(at,trigger,rule_id,change,before,after,actor,reason,remote,before_expires,after_expires,principal,audit_id,operation)
				VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, at.UnixNano(), trigger, c.id, c.kind, c.before.yaml, c.after.yaml,
				source.Actor, source.Reason, source.Remote, c.before.expires, c.after.expires, source.Principal, source.AuditID, source.Operation); err != nil {
				return 0, err
			}
		}
		if _, err = tx.ExecContext(ctx, "DELETE FROM events WHERE seq <= (SELECT MAX(seq) FROM events) - ?", MaxEvents); err != nil {
			return 0, err
		}
	} else if _, err = tx.ExecContext(ctx, "INSERT INTO meta(key,value) VALUES('baseline',?)", at.UTC().Format(time.RFC3339Nano)); err != nil {
		return 0, err
	}
	if source.Failed {
		changes = nil
	}
	for _, c := range changes {
		if c.kind == "removed" {
			_, err = tx.ExecContext(ctx, "DELETE FROM state WHERE rule_id=?", c.id)
		} else {
			_, err = tx.ExecContext(ctx, `INSERT INTO state(rule_id,yaml,expires) VALUES(?,?,?)
				ON CONFLICT(rule_id) DO UPDATE SET yaml=excluded.yaml, expires=excluded.expires`, c.id, c.after.yaml, c.after.expires)
		}
		if err != nil {
			return 0, err
		}
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	if started == 0 {
		return 0, nil
	}
	return len(events), nil
}

// Since reports when the history started, zero before the first record.
func (s *Store) Since(ctx context.Context) (time.Time, error) {
	var v string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM meta WHERE key='baseline'").Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339Nano, v)
}

// Page is a slice of events, newest first. Next is the cursor of the
// following page, 0 at the end.
type Page struct {
	Items []Event `json:"items"`
	Next  int64   `json:"next,omitempty"`
}

// List returns events older than before (0: the newest), for one rule or all.
func (s *Store) List(ctx context.Context, rule string, limit int, before int64) (Page, error) {
	return s.Find(ctx, Filter{Rule: rule}, limit, before)
}

// Filter selects events; empty fields match everything.
type Filter struct {
	Rule, Principal, Operation string
}

// ErrInvalidLimit indicates that a history page size is not positive.
var ErrInvalidLimit = errors.New("rule history limit must be positive")

// Find returns events matching f older than before (0: the newest).
func (s *Store) Find(ctx context.Context, f Filter, limit int, before int64) (Page, error) {
	if limit < 1 {
		return Page{}, ErrInvalidLimit
	}
	if before <= 0 {
		before = 1<<63 - 1
	}
	rows, err := s.db.QueryContext(ctx, `SELECT seq,at,trigger,rule_id,change,before,after,actor,reason,remote,before_expires,after_expires,principal,audit_id,operation FROM events
 WHERE seq < ? AND (? = '' OR rule_id = ?) AND (? = '' OR principal = ?) AND (? = '' OR operation = ?) ORDER BY seq DESC LIMIT ?`,
		before, f.Rule, f.Rule, f.Principal, f.Principal, f.Operation, f.Operation, limit+1)
	if err != nil {
		return Page{}, err
	}
	defer rows.Close()
	page := Page{Items: []Event{}}
	for rows.Next() {
		var e Event
		var at int64
		if err = rows.Scan(&e.Seq, &at, &e.Trigger, &e.Rule, &e.Change, &e.Before, &e.After,
			&e.Actor, &e.Reason, &e.Remote, &e.BeforeExpires, &e.AfterExpires, &e.Principal, &e.AuditID, &e.Operation); err != nil {
			return Page{}, err
		}
		e.At = time.Unix(0, at).UTC()
		if e.Change == "bundle" {
			e.Target = "bundle"
		} else if e.Rule == ExceptionsID {
			e.Target = "exceptions"
		}
		if e.Before != "" {
			e.BeforeVersion = rules.RuleVersion(e.Before)
		}
		if e.After != "" {
			e.AfterVersion = rules.RuleVersion(e.After)
		}
		page.Items = append(page.Items, e)
	}
	if len(page.Items) > limit {
		page.Items = page.Items[:limit]
		page.Next = page.Items[limit-1].Seq
	}
	return page, rows.Err()
}
