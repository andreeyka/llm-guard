package journal

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestRuleAnalytics(t *testing.T) {
	ctx := WithOriginals(context.Background())
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	dir := filepath.Join(t.TempDir(), "journal")
	s, err := Open(dir, 30*24*time.Hour, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	test, real := s.Fingerprint("test@example.org"), s.Fingerprint("ada@lab.test")
	if test == real || test != s.Fingerprint("test@example.org") || len(test) != 16 {
		t.Fatal("fingerprints", test, real)
	}
	put := func(id, endpoint string, at time.Time, hits ...Hit) {
		t.Helper()
		if err := s.Put(ctx, Record{ID: id, Endpoint: endpoint, Status: "masked", Revision: "r", Started: at, Finished: at, Hits: hits}); err != nil {
			t.Fatal(err)
		}
	}
	day1, day2 := now.Add(-48*time.Hour), now.Add(-time.Hour)
	put("f1", "openai", day1,
		Hit{ID: "q1", RuleID: "email", Direction: "request", Type: "email", Path: "/input", Value: test, Original: "test@example.org"},
		Hit{ID: "q2", RuleID: "email", Direction: "request", Type: "email", Path: "/input", Value: real, Original: "ada@lab.test"},
		Hit{ID: "r1", RuleID: "email", Direction: "response", Type: "email", Value: real})
	put("f2", "anthropic", day2,
		Hit{ID: "q1", RuleID: "email", Direction: "request", Type: "email", Path: "/messages", Value: test, Original: "test@example.org"},
		Hit{ID: "o1", RuleID: "inv", Direction: "request", Type: "asset_id", Observed: true, Value: s.Fingerprint("INV-1")},
		Hit{ID: "o2", RuleID: "mail2", Direction: "request", Type: "email", Observed: true, CoveredBy: "email", Value: test})
	put("f3", "openai", day2.Add(time.Minute), Hit{ID: "q1", RuleID: "email", Direction: "request", Type: "email", Value: test})
	if err = s.SetVerdict(ctx, Verdict{Rule: "email", Value: test, Verdict: VerdictFalsePositive, FlowID: "f1", HitID: "q1"}); err != nil {
		t.Fatal(err)
	}
	if err = s.SetVerdict(ctx, Verdict{Rule: "email", Value: real, Verdict: "maybe"}); err == nil {
		t.Fatal("unknown verdict accepted")
	}
	a, err := s.RuleAnalytics(ctx, "email", 10)
	if err != nil {
		t.Fatal(err)
	}
	if a.Total != 5 || a.Masked != 4 || a.Restored != 1 || a.Observed != 0 || a.Flows != 3 || a.Values != 2 || a.Fingerprinted != 4 {
		t.Fatalf("%+v", a)
	}
	if len(a.Days) != 2 || a.Days[0].Masked != 2 || a.Days[0].Restored != 1 || a.Days[1].Masked != 2 {
		t.Fatalf("days %+v", a.Days)
	}
	if len(a.Endpoints) != 2 || a.Endpoints[0] != (Count{"openai", 3}) || len(a.Paths) != 2 || a.Paths[0] != (Count{"/input", 2}) {
		t.Fatalf("breakdowns %+v %+v", a.Endpoints, a.Paths)
	}
	if len(a.Top) != 2 || a.Top[0].Value != test || a.Top[0].Count != 3 || a.Top[0].Flows != 3 || a.Top[0].Verdict != VerdictFalsePositive ||
		a.Top[0].LastFlow != "f3" || a.Top[0].ExampleFlow != "f2" || a.Top[0].ExampleHit != "q1" ||
		a.Top[0].Example != "test@example.org" || a.Top[1].Example != "ada@lab.test" {
		t.Fatalf("top %+v", a.Top)
	}
	if a.Verdicts.FalsePositive != 1 || a.Verdicts.FalseHits != 3 {
		t.Fatalf("verdicts %+v", a.Verdicts)
	}
	mail2, _ := s.RuleAnalytics(ctx, "mail2", 10)
	if mail2.Observed != 1 || mail2.Covered != 1 || len(mail2.CoveredBy) != 1 || mail2.CoveredBy[0].Key != "email" {
		t.Fatalf("observed %+v", mail2)
	}
	report, flows, err := s.Report(ctx)
	if err != nil || flows != 3 || len(report) != 3 {
		t.Fatal(report, flows, err)
	}
	if r := report[0]; r.Rule != "email" || r.TopValue != 3 || r.Values != 2 || r.FalseValues != 1 || r.FalseHits != 3 || !r.LastSeen.Equal(day2.Add(time.Minute)) {
		t.Fatalf("%+v", r)
	}
	// Verdicts and the salt outlive the journal.
	s.Close()
	if s, err = Open(dir, 30*24*time.Hour, func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Fingerprint("ada@lab.test") != real {
		t.Fatal("salt changed")
	}
	if v, _ := s.Verdicts(ctx, "email"); len(v) != 1 || v[0].Verdict != VerdictFalsePositive {
		t.Fatal(v)
	}
	if err = s.SetVerdict(ctx, Verdict{Rule: "email", Value: test}); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.Verdicts(ctx, ""); len(v) != 0 {
		t.Fatal(v)
	}
}

func TestShadowedAnalytics(t *testing.T) {
	now := time.Now()
	s, err := Open(filepath.Join(t.TempDir(), "journal"), time.Hour, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, r := range []Record{
		{ID: "first", Shadowed: []Shadowed{{Rule: "a", By: "x", Count: 2}, {Rule: "b", By: "y", Count: 4}}},
		{ID: "second", Shadowed: []Shadowed{{Rule: "a", By: "x", Count: 1}, {Rule: "a", By: "y", Count: 3}},
			Hits: []Hit{{ID: "q1", RuleID: "b", Direction: "request"}}},
		{ID: "legacy"},
		{ID: "expired", Finished: now.Add(-time.Hour), Shadowed: []Shadowed{{Rule: "a", By: "old", Count: 20}}},
	} {
		if err := s.Put(t.Context(), r); err != nil {
			t.Fatal(err)
		}
	}
	a, err := s.RuleAnalytics(t.Context(), "a", 10)
	if err != nil || a.Lost != 6 || a.Masked != 0 || !slices.Equal(a.LostTo, []Count{{"x", 3}, {"y", 3}}) {
		t.Fatalf("analytics: %+v, %v", a, err)
	}
	rows, flows, err := s.Report(t.Context())
	if err != nil || flows != 3 || len(rows) != 2 || rows[0].Rule != "a" || rows[0].Masked != 0 || rows[0].Lost != 6 || rows[0].TopBy != "x" ||
		rows[1].Rule != "b" || rows[1].Masked != 1 || rows[1].Lost != 4 || rows[1].TopBy != "y" {
		t.Fatalf("report: %+v, %d, %v", rows, flows, err)
	}
}

func TestDroppedFlowsExcludedFromReportAndVisibleInFacets(t *testing.T) {
	now := time.Now()
	s, err := Open(filepath.Join(t.TempDir(), "journal"), time.Hour, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, r := range []Record{
		{ID: "f-masked", Endpoint: "openai-chat", Status: "masked", Started: now, Finished: now, Hits: []Hit{{ID: "q1", RuleID: "email", Direction: "request"}}},
		{ID: "f-dropped-1", Endpoint: "chatgpt-codex-otlp-metrics", Status: "dropped", Reason: "telemetry_dropped", Started: now, Finished: now},
		{ID: "f-dropped-2", Endpoint: "anthropic-event-logging", Status: "dropped", Reason: "telemetry_dropped", Started: now, Finished: now},
	} {
		if err := s.Put(t.Context(), r); err != nil {
			t.Fatal(err)
		}
	}

	// Report excludes dropped telemetry flows from the total flows denominator.
	_, flows, err := s.Report(t.Context())
	if err != nil || flows != 1 {
		t.Fatalf("Report flows = %d, want 1 (err=%v)", flows, err)
	}

	// Facets and Flows list expose dropped status cleanly.
	facets, err := s.Facets(t.Context())
	if err != nil || !slices.Contains(facets.Statuses, "dropped") {
		t.Fatalf("Facets statuses = %v (err=%v), want dropped", facets.Statuses, err)
	}
	page, err := s.Flows(t.Context(), FlowQuery{Status: "dropped", Limit: 10})
	if err != nil || len(page.Items) != 2 {
		t.Fatalf("Flows(status=dropped) = %d items (err=%v), want 2", len(page.Items), err)
	}
}
