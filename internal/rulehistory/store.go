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
	"os"
	"path/filepath"
	"slices"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"llm-guard/internal/catalog"
)

// MaxEvents bounds the history; the oldest events go first.
const MaxEvents = 20000

const schemaVersion = 1

const schema = `
CREATE TABLE IF NOT EXISTS state(rule_id TEXT PRIMARY KEY, yaml TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, trigger TEXT NOT NULL,
  rule_id TEXT NOT NULL, change TEXT NOT NULL, before TEXT NOT NULL, after TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_rule ON events(rule_id, seq DESC);
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);`

type Store struct{ db *sql.DB }

// Event is one rule change. Before is empty for an added rule, After for a removed one.
type Event struct {
	Seq           int64     `json:"seq"`
	At            time.Time `json:"at"`
	Trigger       string    `json:"trigger"`
	Rule          string    `json:"rule"`
	Change        string    `json:"change"`
	Before        string    `json:"before"`
	After         string    `json:"after"`
	BeforeVersion string    `json:"before_version,omitempty"`
	AfterVersion  string    `json:"after_version,omitempty"`
}

func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(abs, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	f.Close()
	uri := url.URL{Scheme: "file", Path: abs, RawQuery: "_journal_mode=WAL&_busy_timeout=2500"}
	db, err := sql.Open("sqlite3", uri.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	var version int
	if err = db.QueryRow("PRAGMA user_version").Scan(&version); err == nil && version > schemaVersion {
		err = errors.New("rule history was written by a newer version")
	}
	if err == nil {
		_, err = db.Exec(schema + "PRAGMA user_version = 1;")
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// Record compares rules with the last recorded state and stores one event per
// added, changed or removed rule. The first call only records the baseline.
func (s *Store) Record(ctx context.Context, at time.Time, trigger string, rules map[string]string) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var started int
	if err = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM meta WHERE key='baseline'").Scan(&started); err != nil {
		return 0, err
	}
	state := map[string]string{}
	rows, err := tx.QueryContext(ctx, "SELECT rule_id, yaml FROM state")
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var id, y string
		if err = rows.Scan(&id, &y); err != nil {
			rows.Close()
			return 0, err
		}
		state[id] = y
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return 0, err
	}
	type change struct{ id, kind, before, after string }
	var changes []change
	for _, id := range slices.Sorted(maps.Keys(rules)) {
		if was, ok := state[id]; !ok {
			changes = append(changes, change{id, "added", "", rules[id]})
		} else if was != rules[id] {
			changes = append(changes, change{id, "changed", was, rules[id]})
		}
	}
	for _, id := range slices.Sorted(maps.Keys(state)) {
		if _, ok := rules[id]; !ok {
			changes = append(changes, change{id, "removed", state[id], ""})
		}
	}
	if started > 0 {
		for _, c := range changes {
			if _, err = tx.ExecContext(ctx, "INSERT INTO events(at,trigger,rule_id,change,before,after) VALUES(?,?,?,?,?,?)",
				at.UnixNano(), trigger, c.id, c.kind, c.before, c.after); err != nil {
				return 0, err
			}
		}
		if _, err = tx.ExecContext(ctx, "DELETE FROM events WHERE seq <= (SELECT MAX(seq) FROM events) - ?", MaxEvents); err != nil {
			return 0, err
		}
	} else if _, err = tx.ExecContext(ctx, "INSERT INTO meta(key,value) VALUES('baseline',?)", at.UTC().Format(time.RFC3339Nano)); err != nil {
		return 0, err
	}
	for _, c := range changes {
		if c.kind == "removed" {
			_, err = tx.ExecContext(ctx, "DELETE FROM state WHERE rule_id=?", c.id)
		} else {
			_, err = tx.ExecContext(ctx, "INSERT INTO state(rule_id,yaml) VALUES(?,?) ON CONFLICT(rule_id) DO UPDATE SET yaml=excluded.yaml", c.id, c.after)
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
	return len(changes), nil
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
	if before <= 0 {
		before = 1<<63 - 1
	}
	rows, err := s.db.QueryContext(ctx, `SELECT seq,at,trigger,rule_id,change,before,after FROM events
 WHERE seq < ? AND (? = '' OR rule_id = ?) ORDER BY seq DESC LIMIT ?`, before, rule, rule, limit+1)
	if err != nil {
		return Page{}, err
	}
	defer rows.Close()
	page := Page{Items: []Event{}}
	for rows.Next() {
		var e Event
		var at int64
		if err = rows.Scan(&e.Seq, &at, &e.Trigger, &e.Rule, &e.Change, &e.Before, &e.After); err != nil {
			return Page{}, err
		}
		e.At = time.Unix(0, at).UTC()
		if e.Before != "" {
			e.BeforeVersion = catalog.RuleVersion(e.Before)
		}
		if e.After != "" {
			e.AfterVersion = catalog.RuleVersion(e.After)
		}
		page.Items = append(page.Items, e)
	}
	if len(page.Items) > limit {
		page.Items = page.Items[:limit]
		page.Next = page.Items[limit-1].Seq
	}
	return page, rows.Err()
}
