package state

import (
	"context"
	"llm-guard/internal/domain"
	"testing"
	"time"
)

func secret(s string) domain.SecretText { v, _ := domain.NewSecretText(s); return v }
func TestPairsCollision(t *testing.T) {
	var p Pairs
	if p.Remember("a", secret("one")) != nil || p.Remember("a", secret("one")) != nil || p.Remember("a", secret("two")) == nil {
		t.Fatal("collision policy")
	}
	if v, _ := p.Lookup("a"); v != secret("one") {
		t.Fatal("overwritten")
	}
}

var scope = Scope{Project: "project", Upstream: "api", Client: "local"}

func TestHistoryIsolationAndReplay(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	h := NewMemoryHistory(time.Hour, func() time.Time { return now })
	root := Snapshot{}
	root.Pairs.Remember("a", secret("one"))
	if e := h.Save(ctx, scope, "A", root); e != nil {
		t.Fatal(e)
	}
	child, ok, e := h.Load(ctx, scope, "A")
	if !ok || e != nil {
		t.Fatal("missing parent")
	}
	child.Pairs.Remember("b", secret("two"))
	now = now.Add(time.Minute)
	if e = h.Save(ctx, scope, "B", child); e != nil {
		t.Fatal(e)
	}
	sibling, _, _ := h.Load(ctx, scope, "A")
	if _, ok = sibling.Pairs.Lookup("b"); ok {
		t.Fatal("fork leak")
	}
	sibling.Pairs.Remember("c", secret("three"))
	if e = h.Save(ctx, scope, "C", sibling); e != nil {
		t.Fatal(e)
	}
	if e = h.Save(ctx, scope, "B", sibling); e == nil {
		t.Fatal("conflicting repeat")
	}
	now = now.Add(59 * time.Minute)
	if e = h.Save(ctx, scope, "B", child); e != nil {
		t.Fatal(e)
	}
	now = now.Add(time.Minute)
	if _, ok, _ = h.Load(ctx, scope, "B"); ok {
		t.Fatal("replay extended TTL")
	}
	for _, other := range []Scope{{Project: "other", Upstream: "api", Client: "local"}, {Project: "project", Upstream: "api", Client: "other"}} {
		if _, ok, _ := h.Load(ctx, other, "A"); ok {
			t.Fatal("scope leak")
		}
	}
	if e = h.Save(ctx, scope, "empty", Snapshot{}); e != nil {
		t.Fatal(e)
	}
	if _, ok, _ = h.Load(ctx, scope, "empty"); ok {
		t.Fatal("empty root persisted")
	}
}
func TestSlidingTTL(t *testing.T) {
	ctx := context.Background()
	monday := time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)
	now := monday
	h := NewMemoryHistory(24*time.Hour, func() time.Time { return now })
	var root Snapshot
	root.Pairs.Remember("a", secret("one"))
	if e := h.Save(ctx, scope, "A", root); e != nil {
		t.Fatal(e)
	}
	now = monday.Add(8 * time.Hour)
	parent, ok, _ := h.Load(ctx, scope, "A")
	if !ok {
		t.Fatal("parent")
	}
	if e := h.Save(ctx, scope, "B", parent); e != nil {
		t.Fatal(e)
	}
	now = now.Add(24*time.Hour - time.Minute)
	inflight, ok, _ := h.Load(ctx, scope, "B")
	if !ok {
		t.Fatal("inflight")
	}
	now = now.Add(time.Minute)
	h.Prune()
	if _, ok, _ := h.Load(ctx, scope, "A"); ok {
		t.Fatal("expiry boundary")
	}
	now = now.Add(time.Minute)
	if e := h.Save(ctx, scope, "C", inflight); e != nil {
		t.Fatal(e)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if e := h.Save(cancelled, scope, "D", inflight); e == nil {
		t.Fatal("cancelled save")
	}
	now = now.Add(24*time.Hour - time.Nanosecond)
	if _, ok, _ := h.Load(ctx, scope, "C"); !ok {
		t.Fatal("descendant expired early")
	}
	now = now.Add(time.Nanosecond)
	if _, ok, _ := h.Load(ctx, scope, "C"); ok {
		t.Fatal("descendant did not expire")
	}
	fresh := NewMemoryHistory(24*time.Hour, time.Now)
	if _, ok, _ := fresh.Load(ctx, scope, "C"); ok {
		t.Fatal("restart retained state")
	}
}
