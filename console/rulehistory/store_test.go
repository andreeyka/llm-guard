package rulehistory

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHistoryRecordsChangesAfterBaseline(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(privateTempDir(t), "h", "rules-history.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(100, 0)
	if n, err := s.Record(ctx, at, "startup", map[string]string{"a": "id: a\n", "b": "id: b\n"}); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	updated := map[string]string{"a": "id: a\naction: disabled\n", "c": "id: c\n"}
	source := Attribution{Actor: "operator", Reason: "policy review", Remote: "127.0.0.1"}
	if n, err := s.Record(ctx, at.Add(time.Second), "console", updated, source); err != nil || n != 3 {
		t.Fatal(n, err)
	}
	s.Close()
	// The history survives a restart, and an unchanged catalog adds nothing.
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if n, err := s.Record(ctx, at.Add(2*time.Second), "startup", updated); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	page, err := s.List(ctx, "", 2, 0)
	if err != nil || len(page.Items) != 2 || page.Next == 0 {
		t.Fatal(page, err)
	}
	rest, err := s.List(ctx, "", 2, page.Next)
	if err != nil || len(rest.Items) != 1 || rest.Next != 0 {
		t.Fatal(rest, err)
	}
	for _, e := range append(page.Items, rest.Items...) {
		if e.Actor != "operator" || e.Reason != "policy review" || e.Remote != "127.0.0.1" {
			t.Fatalf("attribution for %s: %+v", e.Rule, e)
		}
	}
	a, err := s.List(ctx, "a", 10, 0)
	if err != nil || len(a.Items) != 1 || a.Items[0].Change != "changed" || a.Items[0].Trigger != "console" ||
		a.Items[0].BeforeVersion == "" || a.Items[0].BeforeVersion == a.Items[0].AfterVersion {
		t.Fatalf("%+v %v", a, err)
	}
	b, _ := s.List(ctx, "b", 10, 0)
	if len(b.Items) != 1 || b.Items[0].Change != "removed" || b.Items[0].After != "" {
		t.Fatalf("%+v", b)
	}
}

func TestMigrateV1PreservesEventsAndBaseline(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(privateTempDir(t), "history.db")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`
CREATE TABLE state(rule_id TEXT PRIMARY KEY, yaml TEXT NOT NULL);
CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, trigger TEXT NOT NULL,
  rule_id TEXT NOT NULL, change TEXT NOT NULL, before TEXT NOT NULL, after TEXT NOT NULL);
CREATE INDEX events_rule ON events(rule_id, seq DESC);
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT INTO state VALUES('email', 'second');
INSERT INTO meta VALUES('baseline', '2025-01-01T00:00:00Z');
INSERT INTO events VALUES(42, 1, 'file', 'email', 'changed', 'first', 'second');
PRAGMA user_version = 1;`)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	start, err := s.Since(ctx)
	if err != nil || !start.Equal(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("baseline = %v, err = %v", start, err)
	}
	if n, err := s.Record(ctx, start.Add(time.Hour), "startup", map[string]string{"email": "third"}); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	page, err := s.List(ctx, "email", 10, 0)
	if err != nil || len(page.Items) != 2 {
		t.Fatal(page, err)
	}
	newest, old := page.Items[0], page.Items[1]
	if newest.Seq != 43 || newest.Change != "changed" || newest.Before != "second" || newest.After != "third" ||
		old.Seq != 42 || old.Trigger != "file" || old.Before != "first" || old.After != "second" {
		t.Fatalf("migrated history = %+v", page.Items)
	}
	for _, e := range page.Items {
		if e.Actor != "" || e.Reason != "" || e.Remote != "" || e.BeforeExpires != nil || e.AfterExpires != nil {
			t.Fatalf("unexpected attribution: %+v", e)
		}
	}
}

func TestSameModeDeadlineChanges(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(privateTempDir(t), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	at := time.Date(2025, 10, 1, 11, 0, 0, 0, time.UTC)
	first, second := at.Add(time.Hour), at.Add(2*time.Hour)
	rules := map[string]string{"email": "action: disabled"}
	record := func(trigger string, expiry map[string]time.Time, want int) {
		t.Helper()
		n, err := s.Record(ctx, at, trigger, rules, Attribution{Expires: expiry})
		if err != nil || n != want {
			t.Fatalf("record %s = %d, %v; want %d", trigger, n, err, want)
		}
	}
	record("startup", map[string]time.Time{"email": first}, 0)
	record("console", map[string]time.Time{"email": second}, 1)
	record("watch", map[string]time.Time{"email": second.In(time.FixedZone("offset", 7200))}, 0)
	record("console", nil, 1)

	page, err := s.List(ctx, "email", 10, 0)
	if err != nil || len(page.Items) != 2 {
		t.Fatal(page, err)
	}
	permanent, renewed := page.Items[0], page.Items[1]
	if permanent.BeforeExpires == nil || !permanent.BeforeExpires.Equal(second) || permanent.AfterExpires != nil {
		t.Fatalf("permanent override: %+v", permanent)
	}
	if renewed.BeforeExpires == nil || !renewed.BeforeExpires.Equal(first) || renewed.AfterExpires == nil || !renewed.AfterExpires.Equal(second) {
		t.Fatalf("renewed override: %+v", renewed)
	}
	for _, e := range page.Items {
		if e.Change != "changed" || e.Before != rules["email"] || e.After != rules["email"] || e.BeforeVersion != e.AfterVersion {
			t.Fatalf("deadline-only change affected rule version: %+v", e)
		}
	}
}

func TestExceptionHistorySharesTransactionWithoutRuleCollision(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(privateTempDir(t), "history.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rules := map[string]string{"exceptions": "id: exceptions"}
	at := time.Now()
	if n, err := s.Record(ctx, at, "startup", rules); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	first := "- value: first\n"
	second := first + "- value: second\n"
	for _, step := range []struct {
		yaml string
		want int
	}{{first, 1}, {first, 0}, {second, 1}, {"", 1}} {
		n, err := s.Record(ctx, at, "console", rules, Attribution{Actor: "Alice", ExceptionsYAML: step.yaml})
		if err != nil || n != step.want {
			t.Fatal(n, err)
		}
	}
	if len(rules) != 1 {
		t.Fatal("record modified the caller's rules")
	}
	page, err := s.List(ctx, "", 10, 0)
	if err != nil || len(page.Items) != 3 {
		t.Fatal(page, err)
	}
	if page.Items[0].Before != second || page.Items[0].After != "" || page.Items[1].Before != first || page.Items[1].After != second || page.Items[2].After != first {
		t.Fatal(page)
	}
	for _, ev := range page.Items {
		if ev.Target != "exceptions" || ev.Actor != "Alice" || ev.Rule == "exceptions" {
			t.Fatal(ev)
		}
	}
	if page, err := s.List(ctx, "exceptions", 10, 0); err != nil || len(page.Items) != 0 {
		t.Fatal(page, err)
	}
}

func TestFailedPublicationDoesNotAdvanceBaseline(t *testing.T) {
	s, err := Open(filepath.Join(privateTempDir(t), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	now := time.Now()
	before := map[string]string{"a": "id: a\naction: enforce\n"}
	after := map[string]string{"a": "id: a\naction: disabled\n"}
	if _, err = s.Record(ctx, now, "startup", before); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Record(ctx, now, "console", after, Attribution{Failed: true, AuditID: "failed-1", Principal: "M:admin"}); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if n, err := s.Record(ctx, now, "console", after, Attribution{AuditID: "applied-2"}); err != nil || n != 1 {
		t.Fatal("failure advanced baseline", n, err)
	}
	page, err := s.List(ctx, "a", 10, 0)
	if err != nil || len(page.Items) != 2 {
		t.Fatal(page, err)
	}
	if page.Items[0].Change != "changed" || page.Items[1].Change != "failed" || page.Items[0].Before != before["a"] {
		t.Fatal(page)
	}
}
