package journal

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestJournalLifecycle(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(20000, 0)
	dir := filepath.Join(t.TempDir(), "journal")
	open := func() *Store {
		t.Helper()
		s, err := Open(dir, time.Hour, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	rec := Record{ID: "flow-a", Status: "masked", Revision: "rev-1", Started: now, Finished: now, OriginalRequest: Body{Text: "ada@lab.test", Available: true}, RuleYAML: map[string]string{"email": "id: email"}, Hits: []Hit{{ID: "one", RuleID: "email", Revision: "rev-1"}, {ID: "two", RuleID: "email", Revision: "rev-1"}}}
	if err := s.Put(ctx, rec); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, rec); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = open()
	defer s.Close()
	found, e := s.Flow(ctx, rec.ID)
	if e != nil || found.OriginalRequest != rec.OriginalRequest || len(found.Hits) != 2 {
		t.Fatalf("flow %+v %v", found, e)
	}
	rules, e := s.Rules(ctx)
	if e != nil || len(rules) != 1 || rules[0].LastHit != "two" || rules[0].Count != 2 {
		t.Fatalf("rules %+v %v", rules, e)
	}
	page, e := s.Hits(ctx, "email", 1, 1)
	if e != nil || len(page) != 1 || page[0].ID != "one" {
		t.Fatalf("hits %+v %v", page, e)
	}
	yaml, e := s.RuleVersion(ctx, "email", "rev-1")
	if e != nil || yaml != "id: email" {
		t.Fatal(yaml, e)
	}
	now = now.Add(2 * time.Hour)
	_, e = s.Flow(ctx, rec.ID)
	if !errors.Is(e, sql.ErrNoRows) {
		t.Fatal("expired flow", e)
	}
	_, e = s.RuleVersion(ctx, "email", "rev-1")
	if !errors.Is(e, sql.ErrNoRows) {
		t.Fatal("expired version", e)
	}
	files, e := os.ReadDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	for _, f := range files {
		fi, e := f.Info()
		if e != nil || fi.Mode().Perm()&0077 != 0 {
			t.Fatalf("permissions %v %v", fi, e)
		}
	}
}

func TestWriterOmissionAndBounds(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "db")
	s, e := Open(dir, time.Hour, time.Now)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	w := NewWriter(s, false)
	secret := "ada@lab.test"
	for _, status := range []string{"masked", "passed", "observed", "blocked"} {
		rec := Record{ID: status, Status: status, Finished: time.Now(), OriginalRequest: Body{Text: secret, Available: true}, SentRequest: Body{Text: "[dlp:secret:Synthet1]", Available: true}, ReceivedResponse: Body{Text: secret, Available: true}, ClientResponse: Body{Text: secret, Available: true}, Hits: []Hit{{ID: "h1", Original: secret, RuleID: "email", Replacement: "[dlp:secret:Synthet1]"}}}
		if !w.TryRecord(rec) {
			t.Fatal("queue refused")
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"masked", "passed", "observed", "blocked"} {
		r, e := s.Flow(ctx, id)
		if e != nil || r.OriginalRequest.Available || r.ReceivedResponse.Available || r.ClientResponse.Available || r.Hits[0].Original != "" || r.SentRequest.Available != (id == "masked") {
			t.Fatalf("%s: %+v %v", id, r, e)
		}
	}
	if w.TryRecord(Record{}) {
		t.Fatal("closed queue accepted write")
	}
	for _, f := range []string{"journal.db", "journal.db-wal"} {
		b, e := os.ReadFile(filepath.Join(dir, f))
		if e == nil && strings.Contains(string(b), secret) {
			t.Fatal("plaintext in SQLite", f)
		}
	}
}

func TestQueueAndTTL(t *testing.T) {
	s, e := Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	// Holding the only SQL connection simulates slow storage without slowing the caller.
	conn, e := s.db.Conn(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	w := NewWriter(s, true)
	dropped := 0
	for i := 0; i < 128; i++ {
		if !w.TryRecord(Record{ID: "repeat", Status: "passed"}) {
			dropped++
		}
	}
	if dropped == 0 || w.Dropped() != uint64(dropped) {
		t.Fatal("queue failed to account for backpressure", dropped, w.Dropped())
	}
	conn.Close()
	if e := w.Close(); e != nil {
		t.Fatal(e)
	}
}

func TestJournalHistoricalRule(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(20000, 0)
	dir := filepath.Join(t.TempDir(), "journal")
	s, e := Open(dir, time.Hour, func() time.Time { return now })
	if e != nil {
		t.Fatal(e)
	}
	put := func(id, rev, yaml string, hs []Hit) {
		t.Helper()
		if err := s.Put(ctx, Record{ID: id, Revision: rev, Finished: now, RuleYAML: map[string]string{"email": yaml}, Hits: hs}); err != nil {
			t.Fatal(err)
		}
	}
	put("one", "v1", "version one", []Hit{{ID: "q1", RuleID: "email", Revision: "v1"}})
	now = now.Add(30 * time.Minute)
	put("two", "v2", "version two", []Hit{{ID: "r1", RuleID: "email", Revision: "v1", SourceFlowID: "one", SourceID: "q1"}})
	s.Close()
	s, e = Open(dir, time.Hour, func() time.Time { return now })
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	now = now.Add(40 * time.Minute)
	if e = s.Prune(ctx); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Flow(ctx, "one"); !errors.Is(e, sql.ErrNoRows) {
		t.Fatal(e)
	}
	if yaml, e := s.RuleVersion(ctx, "email", "v1"); e != nil || yaml != "version one" {
		t.Fatal(yaml, e)
	}
	if rows, e := s.Rules(ctx); e != nil || len(rows) != 1 || rows[0].Count != 1 || rows[0].Revision != "v2" {
		t.Fatal(rows, e)
	}
}

func TestRequestSizeStatsAcrossJournalVersions(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(20000, 0)
	dir := filepath.Join(t.TempDir(), "journal")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	// Start with the old schema and a summary written before lengths were recorded.
	db, err := sql.Open("sqlite3", filepath.Join(dir, "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE flows(id TEXT PRIMARY KEY, finished INTEGER NOT NULL, revision TEXT NOT NULL, summary BLOB NOT NULL, bodies BLOB NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO flows VALUES(?, ?, ?, ?, ?)", "old", now.UnixNano(), "v1", []byte(`{"id":"old"}`), []byte(`[{"text":"preview","available":true}]`)); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := Open(dir, time.Hour, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	check := func(want RequestSizeStats) {
		t.Helper()
		stats, err := store.RequestSizeStats(ctx)
		if err != nil || !reflect.DeepEqual(stats, want) {
			t.Fatalf("stats %+v, want %+v, err %v", stats, want, err)
		}
	}
	check(RequestSizeStats{Requests: 1})
	zero, size, elapsed, findings := int64(0), int64(2<<20), int64(time.Millisecond), int64(HitLimit+8)
	if err := store.Put(ctx, Record{ID: "empty", RequestBodyBytes: &zero, RequestProcessingNS: &zero, RequestFindings: &zero}); err != nil {
		t.Fatal(err)
	}
	check(RequestSizeStats{Requests: 2, Measured: 1, MaxBytes: &zero, TimedRequests: 1, MaxProcessingNS: &zero, ScannedRequests: 1})
	for _, r := range []Record{
		{ID: "large", RequestBodyBytes: &size},
		{ID: "large", RequestBodyBytes: &size, RequestProcessingNS: &elapsed, RequestFindings: &findings, Hits: []Hit{{ID: "first"}, {ID: "second"}}},
		{ID: "failed", RequestProcessingNS: &elapsed},
		{ID: "expired", Finished: now.Add(-time.Hour), RequestBodyBytes: &size, RequestProcessingNS: &elapsed, RequestFindings: &findings},
	} {
		if err := store.Put(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	check(RequestSizeStats{Requests: 4, Measured: 2, TotalBytes: size, MaxBytes: &size,
		TimedRequests: 3, TotalProcessingNS: 2 * elapsed, MaxProcessingNS: &elapsed, ScannedRequests: 2, TotalFindings: findings})
	now = now.Add(time.Hour)
	check(RequestSizeStats{})
}
