package journal

import (
	"path/filepath"
	"testing"
	"time"
)

func TestAlertStatsWindows(t *testing.T) {
	now := time.Now()
	s, err := Open(filepath.Join(t.TempDir(), "db"), 3*time.Hour, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := t.Context()
	for i, age := range []time.Duration{4 * time.Hour, 2 * time.Hour, time.Hour, 0, -time.Minute} {
		id := string(rune('a' + i))
		at := now.Add(-age)
		err = s.Put(ctx, Record{ID: id, Started: at, Finished: at, ObserveSkipped: true, Hits: []Hit{{ID: "1", Direction: "request", RuleID: "a", Value: "fp", Observed: true}, {ID: "2", Direction: "response", RuleID: "a", Value: "fp"}}})
		if err != nil {
			t.Fatal(err)
		}
	}
	if err = s.SetVerdict(ctx, Verdict{Rule: "a", Value: "fp", Verdict: VerdictFalsePositive}); err != nil {
		t.Fatal(err)
	}
	a, err := s.AlertStats(ctx, now)
	if err != nil || a.Flows != 1 || a.Skipped != 1 || a.BaselineHours != 1 || !a.HasBaselineTraffic || len(a.Rules) != 1 || a.Rules[0] != (AlertRule{"a", 1, 2, 3, 3}) {
		t.Fatal(a, err)
	}
}

func TestAlertBaselineTrafficWithoutHits(t *testing.T) {
	now := time.Now()
	s, err := Open(filepath.Join(t.TempDir(), "db"), 48*time.Hour, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	put := func(id string, age time.Duration) {
		t.Helper()
		at := now.Add(-age)
		if err := s.Put(t.Context(), Record{ID: id, Started: at, Finished: at}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(hours float64, traffic bool) {
		t.Helper()
		a, err := s.AlertStats(t.Context(), now)
		if err != nil || a.BaselineHours != hours || a.HasBaselineTraffic != traffic {
			t.Fatal(a, err)
		}
	}
	check(0, false)
	put("current", 0)
	put("before-window", 30*time.Hour)
	check(24, false)
	put("baseline", 10*time.Hour)
	check(24, true)
}
