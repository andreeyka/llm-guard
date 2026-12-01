package state

import (
	"context"
	"fmt"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"strings"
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
	h := NewMemoryHistory(time.Hour, 256<<20, func() time.Time { return now })
	root := Snapshot{}
	root.Pairs.Remember("a", secret("one"))
	if e := h.Save(ctx, scope, "A", root); e != nil {
		t.Fatal(e)
	}
	for _, other := range []Scope{{Project: "other", Upstream: "api", Client: "local"}, {Project: "project", Upstream: "api", Client: "other"}, {Project: "project", Upstream: "other", Client: "local"}} {
		if _, ok, _ := h.Load(ctx, other, "A"); ok {
			t.Fatal("scope leak")
		}
	}
	other := Scope{Project: "project", Upstream: "api", Client: "neighbor"}
	var neighbor Snapshot
	neighbor.Pairs.Remember("a", secret("other value"))
	if err := h.Save(ctx, other, "A", neighbor); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := h.Load(ctx, other, "A"); err != nil || !ok {
		t.Fatal("missing second principal's response", err)
	} else if v, _ := got.Pairs.Lookup("a"); v != secret("other value") {
		t.Fatal("overlapping response IDs mixed scopes")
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
	if e = h.Save(ctx, scope, "empty", Snapshot{}); e != nil {
		t.Fatal(e)
	}
	// A clean root is a known parent without pairs (S11).
	if got, ok, _ := h.Load(ctx, scope, "empty"); !ok || got.ChainID == "" {
		t.Fatal("empty root not recorded")
	}
}
func TestSlidingTTL(t *testing.T) {
	ctx := context.Background()
	monday := time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)
	now := monday
	h := NewMemoryHistory(24*time.Hour, 256<<20, func() time.Time { return now })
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
	fresh := NewMemoryHistory(24*time.Hour, 256<<20, time.Now)
	if _, ok, _ := fresh.Load(ctx, scope, "C"); ok {
		t.Fatal("restart retained state")
	}
}

func TestUnstoredReplayLeavesDeadline(t *testing.T) {
	now := time.Unix(1000, 0)
	h := NewMemoryHistory(time.Hour, 256<<20, func() time.Time { return now })
	var root Snapshot
	root.Pairs.Remember("a", secret("one"))
	if err := h.Save(t.Context(), scope, "A", root); err != nil {
		t.Fatal(err)
	}
	root, _, _ = h.Load(t.Context(), scope, "A")
	now = now.Add(time.Minute)
	if err := h.Renew(t.Context(), scope, "A", "B", root); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour - time.Second)
	if err := h.Renew(t.Context(), scope, "A", "B", root); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	if _, ok, _ := h.Load(t.Context(), scope, "A"); ok {
		t.Fatal("retry extended deadline")
	}
}

func TestPairOriginCloneAndCollision(t *testing.T) {
	var pairs Pairs
	v, _ := domain.NewSecretText("synthetic")
	const k = domain.Placeholder("synthetic-token")
	if err := pairs.Remember(k, v); err != nil {
		t.Fatal(err)
	}
	clone := pairs.Clone()
	first := PairSource{Origin: domain.Origin{ExchangeID: "synthetic-turn", OccurrenceID: "q1", RuleVersion: "v1"}}
	clone.Attribute(k, first)
	if _, ok := pairs.Source(k); ok {
		t.Fatal("source escaped clone")
	}
	clone.Attribute(k, PairSource{Origin: domain.Origin{ExchangeID: "later-turn"}})
	other, _ := domain.NewSecretText("different")
	if err := clone.Remember(k, other); err == nil {
		t.Fatal("collision accepted")
	}
	if got, ok := clone.Clone().Source(k); !ok || got != first {
		t.Fatal("first provenance lost", got)
	}
}

func TestAliasFormsCollisionIsAtomicAndCloned(t *testing.T) {
	var p Pairs
	if err := p.RememberAlias(domain.EntityTypeCity, map[string]string{"Веларск": "Минск", "Веларске": "Минске"}); err != nil {
		t.Fatal(err)
	}
	metadata := PairSource{Type: domain.EntityTypeCity, RuleID: "city"}
	p.Attribute("Веларске", metadata)
	if s, ok := p.Source("Веларск"); !ok || s != metadata {
		t.Fatal("missing origin for nominative")
	}
	if err := p.RememberAlias(domain.EntityTypeCity, map[string]string{"Свежийск": "Пермь", "Веларске": "Перми"}); err != ErrCollision {
		t.Fatal(err)
	}
	if _, ok := p.Lookup("Свежийск"); ok {
		t.Fatal("partial registration")
	}
	clone := p.Clone()
	if err := clone.RememberAlias(domain.EntityTypeTimezone, map[string]string{"ВЛТ": "МСК"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.AliasForms()["ВЛТ"]; ok {
		t.Fatal("shared snapshot")
	}
}

func TestMemoryStoreEvictsOldestChainOverBudget(t *testing.T) {
	h := NewMemoryHistory(time.Hour, 1700, time.Now)
	for i := 0; i < 5; i++ {
		var s Snapshot
		s.Pairs.Remember("m", secret(strings.Repeat("x", 100)))
		if err := h.Save(t.Context(), scope, fmt.Sprint(i), s); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			h.maxBytes = 3 * h.used
		}
	}
	if h.used > h.maxBytes {
		t.Fatal("budget exceeded", h.used)
	}
	for i := 0; i < 5; i++ {
		_, ok, err := h.Load(t.Context(), scope, fmt.Sprint(i))
		if err != nil || ok != (i >= 2) {
			t.Fatalf("response %d: found=%v err=%v", i, ok, err)
		}
	}
}

func TestMemoryStoreRejectsSnapshotOverBudget(t *testing.T) {
	h := NewMemoryHistory(time.Hour, 1024, time.Now)
	var s Snapshot
	s.Pairs.Remember("m", secret(strings.Repeat("x", 2048)))
	if err := h.Save(t.Context(), scope, "big", s); err == nil {
		t.Fatal("oversize accepted")
	}
	if h.used != 0 || len(h.responses) != 0 || len(h.chains) != 0 {
		t.Fatal("rejected save changed state")
	}
	if err := h.Save(t.Context(), scope, "small", Snapshot{}); err != nil {
		t.Fatal(err)
	}
	parent, _, _ := h.Load(t.Context(), scope, "small")
	before := h.used
	s.ChainID = parent.ChainID
	if err := h.Save(t.Context(), scope, "big", s); err == nil {
		t.Fatal("oversize extension accepted")
	}
	if h.used != before || len(h.responses) != 1 {
		t.Fatal("rejected extension changed state")
	}
}

func TestRenewalsCountAgainstBudget(t *testing.T) {
	h := NewMemoryHistory(time.Hour, 1024, time.Now)
	for _, id := range []string{"old", "active"} {
		if err := h.Save(t.Context(), scope, id, Snapshot{}); err != nil {
			t.Fatal(err)
		}
	}
	parent, _, _ := h.Load(t.Context(), scope, "active")
	for i := 0; i < 100; i++ {
		before := h.used
		err := h.Renew(t.Context(), scope, "active", fmt.Sprint(i), parent)
		if h.used > h.maxBytes {
			t.Fatal("renewal exceeded budget")
		}
		if err != nil {
			if h.used != before {
				t.Fatal("rejected renewal changed state")
			}
			if _, ok, _ := h.Load(t.Context(), scope, "old"); ok {
				t.Fatal("old chain not evicted")
			}
			if _, ok, _ := h.Load(t.Context(), scope, "active"); !ok {
				t.Fatal("active chain lost")
			}
			return
		}
		charged := h.used
		if err := h.Renew(t.Context(), scope, "active", fmt.Sprint(i), parent); err != nil || h.used != charged {
			t.Fatal("replayed renewal changed budget", err)
		}
	}
	t.Fatal("unbounded renewal IDs")
}

func TestMemoryStoreCountsMetadataAndKeys(t *testing.T) {
	for _, field := range []string{"source", "response", "chain", "scope", "renewal"} {
		t.Run(field, func(t *testing.T) {
			h := NewMemoryHistory(time.Hour, 1024, time.Now)
			s := Snapshot{}
			s.Pairs.Remember("m", secret("v"))
			large := strings.Repeat("x", 2048)
			id, namespace := "r", scope
			switch field {
			case "source":
				s.Pairs.Attribute("m", PairSource{Origin: domain.Origin{ExchangeID: large}})
			case "response":
				id = large
			case "chain":
				s.ChainID = large
			case "scope":
				namespace.Client = large
			case "renewal":
				s.ChainID = "chain"
				if err := h.Renew(t.Context(), scope, id, large, s); err == nil {
					t.Fatal("oversize renewal accepted")
				}
				if h.used != 0 || len(h.chains) != 0 {
					t.Fatal("rejected renewal retained state")
				}
				return
			}
			if err := h.Save(t.Context(), namespace, id, s); err == nil {
				t.Fatal("oversize metadata accepted")
			}
			if h.used != 0 || len(h.chains) != 0 {
				t.Fatal("rejected metadata retained state")
			}
		})
	}
}

func TestPruneRemovesExpiredInOrder(t *testing.T) {
	now := time.Unix(1000, 0)
	h := NewMemoryHistory(time.Hour, 4096, func() time.Time { return now })
	h.Save(t.Context(), scope, "A", Snapshot{})
	now = now.Add(time.Minute)
	h.Save(t.Context(), scope, "B", Snapshot{})
	parent, _, _ := h.Load(t.Context(), scope, "A")
	now = now.Add(time.Minute)
	h.Renew(t.Context(), scope, "A", "renewed", parent)
	now = now.Add(time.Hour - time.Minute)
	h.Prune()
	if _, ok, _ := h.Load(t.Context(), scope, "B"); ok {
		t.Fatal("expired B survived")
	}
	if _, ok, _ := h.Load(t.Context(), scope, "A"); !ok {
		t.Fatal("renewed A expired")
	}
	now = now.Add(time.Minute)
	h.Prune()
	if h.used != 0 || len(h.chains) != 0 || len(h.responses) != 0 || h.order.Len() != 0 {
		t.Fatal("prune retained state")
	}
}
