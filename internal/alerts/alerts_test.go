package alerts

import (
	"context"
	"errors"
	"llm-guard/internal/config"
	"llm-guard/internal/journal"
	"llm-guard/internal/rulesmgr"
	"testing"
	"time"
)

type fakeJournal struct {
	stats journal.AlertStats
	err   error
}

func (j *fakeJournal) AlertStats(context.Context, time.Time) (journal.AlertStats, error) {
	return j.stats, j.err
}

func TestConditionsAndCooldown(t *testing.T) {
	now := time.Unix(10000, 0)
	cfg := config.DefaultAlerts()
	j := &fakeJournal{stats: journal.AlertStats{Flows: 10, Skipped: 2, BaselineHours: 24, Rules: []journal.AlertRule{{Rule: "a", Hour: 60, Previous: 480, Day: 100, FalseHits: 21}, {Rule: "b", Previous: 480}}}}
	d := New(cfg, func() time.Time { return now })
	check := func(want int) {
		t.Helper()
		d.evaluate(context.Background(), j)
		if s := d.Snapshot(); s.Active != want {
			t.Fatalf("active=%d, want %d: %+v", s.Active, want, s)
		}
	}
	check(4)
	now = now.Add(time.Minute)
	check(4)
	for _, a := range d.Snapshot().Alerts {
		if a.At.Equal(now) {
			t.Fatal("early reminder")
		}
	}
	now = now.Add(cfg.Cooldown)
	check(4)
	for _, a := range d.Snapshot().Alerts {
		if !a.At.Equal(now) {
			t.Fatal("missing reminder")
		}
	}
	j.err = errors.New("busy")
	j.stats = journal.AlertStats{}
	check(4)
	j.err = nil
	j.stats = journal.AlertStats{Flows: 10, Skipped: 1, BaselineHours: 24, Rules: []journal.AlertRule{{Rule: "a", Hour: 59, Previous: 480, Day: 100, FalseHits: 20}}}
	check(0)
	if len(d.Snapshot().Alerts) != 4 {
		t.Fatal("lost resolved records")
	}
	j.stats.Flows = 0
	j.stats.Rules[0].Hour = 0
	check(0)
}
func TestReloadEdges(t *testing.T) {
	cfg := config.DefaultAlerts()
	cfg.Webhook.URL = "https://example.test"
	now := time.Now()
	d := New(cfg, func() time.Time { return now })
	p := &rulesmgr.Problem{File: "rules.yaml", Rule: "a", Field: "action", Message: "sensitive detail"}
	d.Reload(p)
	d.Reload(p)
	d.Reload(nil)
	d.Reload(nil)
	if len(d.queue) != 2 || d.Snapshot().Active != 0 {
		t.Fatalf("%+v", d.Snapshot())
	}
}

func TestHistoryLimitAndOverflow(t *testing.T) {
	cfg := config.DefaultAlerts()
	cfg.Webhook.URL = "https://example.test"
	d := New(cfg, time.Now)
	for i := 0; i < 110; i++ {
		d.Reload(&rulesmgr.Problem{})
		d.Reload(nil)
	}
	s := d.Snapshot()
	if len(s.Alerts) != 100 || s.Active != 0 || len(d.queue) != cap(d.queue) || s.Webhook.Failures != uint64(220-cap(d.queue)) || s.Webhook.LastError == "" {
		t.Fatal(s.Webhook, len(s.Alerts))
	}
}
