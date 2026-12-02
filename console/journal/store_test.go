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
	ctx := WithOriginals(context.Background())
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
	if e != nil || len(rules) != 1 || rules[0].LastHit != "two" || rules[0].Count != 2 || rules[0].LastSeen == nil {
		t.Fatalf("rules %+v %v", rules, e)
	}
	page, e := s.Hits(ctx, "email", 1, "")
	if e != nil || len(page.Items) != 1 || page.Items[0].ID != "two" || page.Next == "" {
		t.Fatalf("hits %+v %v", page, e)
	}
	page, e = s.Hits(ctx, "email", 1, page.Next)
	if e != nil || len(page.Items) != 1 || page.Items[0].ID != "one" || page.Next != "" {
		t.Fatalf("hits %+v %v", page, e)
	}
	if _, e = s.Hits(ctx, "email", 1, "bad"); !errors.Is(e, ErrCursor) {
		t.Fatal("accepted foreign cursor", e)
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
	ctx := WithOriginals(context.Background())
	dir := filepath.Join(t.TempDir(), "db")
	s, e := Open(dir, time.Hour, time.Now)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	w := NewWriter(s, false, true)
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
	conn, e := s.db.Conn(WithOriginals(context.Background()))
	if e != nil {
		t.Fatal(e)
	}
	w := NewWriter(s, true, true)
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
	ctx := WithOriginals(context.Background())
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

func TestRequestSizeStats(t *testing.T) {
	ctx := WithOriginals(context.Background())
	now := time.Unix(20000, 0)
	dir := filepath.Join(t.TempDir(), "journal")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	// Journals with another layout are refused, see TestOpenRefusesForeignLayoutWithoutDroppingHistory.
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
	check(RequestSizeStats{})
	zero, size, elapsed, findings := int64(0), int64(2<<20), int64(time.Millisecond), int64(HitLimit+8)
	if err := store.Put(ctx, Record{ID: "empty", RequestBodyBytes: &zero, RequestProcessingNS: &zero, RequestFindings: &zero}); err != nil {
		t.Fatal(err)
	}
	check(RequestSizeStats{Requests: 1, Measured: 1, MaxBytes: &zero, TimedRequests: 1, MaxProcessingNS: &zero, ScannedRequests: 1})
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
	check(RequestSizeStats{Requests: 3, Measured: 2, TotalBytes: size, MaxBytes: &size,
		TimedRequests: 3, TotalProcessingNS: 2 * elapsed, MaxProcessingNS: &elapsed, ScannedRequests: 2, TotalFindings: findings})
	now = now.Add(time.Hour)
	check(RequestSizeStats{})
}

func TestFlowPagesAndFilters(t *testing.T) {
	ctx := WithOriginals(context.Background())
	now := time.Unix(20000, 0)
	s, err := Open(filepath.Join(t.TempDir(), "journal"), time.Hour, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	one := int64(1)
	for i, r := range []Record{
		{ID: "a", Status: "masked", Endpoint: "openai-chat", RequestFindings: &one},
		{ID: "b", Status: "clean", Endpoint: "openai-chat"},
		{ID: "c", Status: "masked", Endpoint: "anthropic-messages", RequestFindings: &one},
		{ID: "d", Status: "blocked", Endpoint: "anthropic-messages"},
		{ID: "e", Status: "clean", Endpoint: "openai-chat"}, // same instant as d: ordered by id
	} {
		r.Finished = now.Add(time.Duration(min(i, 3)) * time.Second)
		if err := s.Put(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	ids := func(q FlowQuery) (out []string) {
		t.Helper()
		for {
			page, err := s.Flows(ctx, q)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range page.Items {
				out = append(out, r.ID)
			}
			if page.Next == "" {
				return out
			}
			q.Cursor = page.Next
		}
	}
	for _, tc := range []struct {
		q    FlowQuery
		want []string
	}{
		{FlowQuery{Limit: 2}, []string{"e", "d", "c", "b", "a"}},
		{FlowQuery{Limit: 1, Status: "masked"}, []string{"c", "a"}},
		{FlowQuery{Limit: 1, Endpoint: "openai-chat"}, []string{"e", "b", "a"}},
		{FlowQuery{Limit: 3, WithFindings: true}, []string{"c", "a"}},
	} {
		if got := ids(tc.q); !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("%+v: %v, want %v", tc.q, got, tc.want)
		}
	}
	if _, err := s.Flows(ctx, FlowQuery{Cursor: "%%"}); !errors.Is(err, ErrCursor) {
		t.Fatal(err)
	}
	f, err := s.Facets(ctx)
	if err != nil || !reflect.DeepEqual(f.Endpoints, []string{"anthropic-messages", "openai-chat"}) || !reflect.DeepEqual(f.Statuses, []string{"blocked", "clean", "masked"}) {
		t.Fatal(f, err)
	}
}

func TestMetadataOnlyWriter(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "journal")
	s, err := Open(dir, time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	w := NewWriter(s, true, false)
	secret := "ada@lab.test"
	if !w.TryRecord(Record{ID: "m", Status: "masked", Path: "/v1/chat", OriginalRequest: Body{Text: secret, Available: true}, SentRequest: Body{Text: "[dlp:x]", Available: true}, Hits: []Hit{{ID: "h", RuleID: "email", Path: "/input", Original: secret, Replacement: "[dlp:x]"}}}) {
		t.Fatal("queue refused")
	}
	w.SetCapture(false, false)
	if !w.TryRecord(Record{ID: "m-no-orig", Status: "masked", Path: "/v1/chat", OriginalRequest: Body{Text: secret, Available: true}, Hits: []Hit{{ID: "h", RuleID: "email", Path: "/input", Original: secret, Replacement: "[dlp:x]"}}}) {
		t.Fatal("queue refused")
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	hidden, err := s.Flow(WithoutOriginals(context.Background()), "m")
	if err != nil || !hidden.BodiesOmitted || hidden.OriginalRequest.Available || hidden.SentRequest.Available || hidden.Hits[0].Original != "" || hidden.Hits[0].Path != "" || hidden.Hits[0].Replacement != "[dlp:x]" {
		t.Fatalf("undisclosed metadata flow: %+v %v", hidden, err)
	}
	r, err := s.Flow(WithOriginals(context.Background()), "m")
	if err != nil || !r.BodiesOmitted || r.OriginalRequest.Available || r.SentRequest.Available || r.Hits[0].Original != secret || r.Hits[0].Path != "/input" || r.Hits[0].Replacement != "[dlp:x]" || r.Path != "/v1/chat" {
		t.Fatalf("disclosed metadata flow: %+v %v", r, err)
	}
	noOrig, err := s.Flow(WithOriginals(context.Background()), "m-no-orig")
	if err != nil || !noOrig.BodiesOmitted || !noOrig.OriginalsOmitted || noOrig.Hits[0].Original != "" || noOrig.Hits[0].Path != "" || noOrig.Path != "" {
		t.Fatalf("no-originals metadata flow: %+v %v", noOrig, err)
	}
}
