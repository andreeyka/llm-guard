package state

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

func addTurnPairs(s *Snapshot, turn int) {
	for j := 0; j < 5; j++ {
		k := domain.Placeholder(fmt.Sprintf("marker-%d-%d", turn, j))
		s.Pairs.Remember(k, secret(fmt.Sprintf("original-%d-%d", turn, j)))
		s.Pairs.Attribute(k, PairSource{RuleID: "test", Origin: domain.Origin{ExchangeID: fmt.Sprint(turn)}})
	}
}

func TestMemoryHistoryThousandTurnsLinearBudget(t *testing.T) {
	h := NewMemoryHistory(time.Hour, 8<<20, time.Now)
	otherScope := scope
	otherScope.Client = "other-client"
	if err := h.Save(t.Context(), otherScope, "other-client", Snapshot{}); err != nil {
		t.Fatal(err)
	}
	var s Snapshot
	for i := 0; i < 1000; i++ {
		addTurnPairs(&s, i)
		id := fmt.Sprint(i)
		if err := h.Save(t.Context(), scope, id, s); err != nil {
			t.Fatalf("turn %d: %v", i, err)
		}
		var ok bool
		s, ok, _ = h.Load(t.Context(), scope, id)
		if !ok || s.Pairs.Len() != 5*(i+1) {
			t.Fatalf("turn %d: incomplete snapshot", i)
		}
	}
	if _, ok, _ := h.Load(t.Context(), otherScope, "other-client"); !ok {
		t.Fatal("long chain evicted other client")
	}
	checkMemoryAccounting(t, h)
	t.Logf("1000 turns: %d retained bytes", h.used)
	old, ok, err := h.Load(t.Context(), scope, "100")
	if err != nil || !ok || old.Pairs.Len() != 505 {
		t.Fatal("old snapshot lost", err)
	}
	addTurnPairs(&old, 2000)
	if err := h.Save(t.Context(), scope, "branch", old); err != nil {
		t.Fatal(err)
	}
	branch, _, _ := h.Load(t.Context(), scope, "branch")
	if branch.Pairs.Len() != 510 {
		t.Fatal("branch inherited later pairs")
	}
	if _, ok := branch.Pairs.Lookup("marker-999-0"); ok {
		t.Fatal("branch leaked later pair")
	}
	latest, _, _ := h.Load(t.Context(), scope, "999")
	if latest.Pairs.Len() != 5000 {
		t.Fatal("branch changed sibling")
	}
	checkMemoryAccounting(t, h)
	t.Logf("1000 turns + branch: %d retained bytes", h.used)
}

func TestMemoryHistoryConcurrentBranches(t *testing.T) {
	h := NewMemoryHistory(time.Hour, 8<<20, time.Now)
	var s Snapshot
	addTurnPairs(&s, 0)
	if err := h.Save(t.Context(), scope, "root", s); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				parent, ok, err := h.Load(t.Context(), scope, "root")
				if err != nil || !ok {
					t.Error("missing root", err)
					return
				}
				addTurnPairs(&parent, 1+worker*20+i)
				id := fmt.Sprintf("%d/%d", worker, i)
				if err := h.Save(t.Context(), scope, id, parent); err != nil {
					t.Error(err)
					return
				}
				got, ok, err := h.Load(t.Context(), scope, id)
				if err != nil || !ok || got.Pairs.Len() != 10 {
					t.Error("branch mismatch", err)
					return
				}
			}
		}(worker)
	}
	wg.Wait()
}

func BenchmarkMemoryHistoryTurns(b *testing.B) {
	for _, turns := range []int{100, 200, 400, 1000} {
		for _, operation := range []string{"Publish", "SequentialPublish", "Lookup", "OldLookup"} {
			b.Run(fmt.Sprintf("%s/%d", operation, turns), func(b *testing.B) {
				h := NewMemoryHistory(time.Hour, 1<<40, time.Now)
				var s Snapshot
				for i := 0; i < turns; i++ {
					addTurnPairs(&s, i)
					id := fmt.Sprint(i)
					if err := h.Save(b.Context(), scope, id, s); err != nil {
						b.Fatal(err)
					}
					s, _, _ = h.Load(b.Context(), scope, id)
				}
				retained := h.used
				id := fmt.Sprint(turns - 1)
				if operation == "OldLookup" {
					id = fmt.Sprint(turns / 2)
				}
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if operation == "SequentialPublish" {
						b.StopTimer()
						addTurnPairs(&s, turns+i)
						b.StartTimer()
					}
					if operation == "Publish" || operation == "SequentialPublish" {
						newID := fmt.Sprintf("extra-%d", i)
						if err := h.Save(b.Context(), scope, newID, s); err != nil {
							b.Fatal(err)
						}
						if operation == "SequentialPublish" {
							b.StopTimer()
							s, _, _ = h.Load(b.Context(), scope, newID)
							b.StartTimer()
						}
					} else if _, ok, err := h.Load(b.Context(), scope, id); err != nil || !ok {
						b.Fatal("load", err)
					}
				}
				b.StopTimer()
				b.ReportMetric(float64(retained), "retained-B")
			})
		}
	}
}

func TestMemoryHistoryUntrustedBase(t *testing.T) {
	for _, kind := range []string{"missing", "chain", "scope", "expired", "changed", "removed"} {
		t.Run(kind, func(t *testing.T) {
			now := time.Unix(0, 0)
			h := NewMemoryHistory(time.Hour, 1<<20, func() time.Time { return now })
			var root Snapshot
			addTurnPairs(&root, 0)
			if err := h.Save(t.Context(), scope, "root", root); err != nil {
				t.Fatal(err)
			}
			s, _, _ := h.Load(t.Context(), scope, "root")
			target := scope
			switch kind {
			case "missing":
				s.BaseID = "missing"
			case "chain":
				s.ChainID = "another-chain"
			case "scope":
				target.Client = "another-client"
			case "expired":
				now = now.Add(time.Hour)
			case "changed":
				s.Pairs.values["marker-0-0"] = secret("changed")
			case "removed":
				delete(s.Pairs.values, "marker-0-0")
				delete(s.Pairs.sources, "marker-0-0")
			}
			addTurnPairs(&s, 1)
			if err := h.Save(t.Context(), target, "child", s); err != nil {
				t.Fatal(err)
			}
			got, ok, err := h.Load(t.Context(), target, "child")
			if err != nil || !ok || !got.Pairs.sameMappings(s.Pairs) {
				t.Fatal("bad hint changed snapshot", err)
			}
			if h.responses[responseKey{target, "child"}].parent != nil {
				t.Fatal("bad hint retained a parent")
			}
			checkMemoryAccounting(t, h)
		})
	}
}

func TestMemoryHistoryEvictsBaseWithDescendants(t *testing.T) {
	h := NewMemoryHistory(time.Hour, 1<<20, time.Now)
	var s Snapshot
	addTurnPairs(&s, 0)
	if err := h.Save(t.Context(), scope, "root", s); err != nil {
		t.Fatal(err)
	}
	s, _, _ = h.Load(t.Context(), scope, "root")
	addTurnPairs(&s, 1)
	if err := h.Save(t.Context(), scope, "child", s); err != nil {
		t.Fatal(err)
	}
	inflight, _, _ := h.Load(t.Context(), scope, "child")
	h.maxBytes = h.used
	if err := h.Save(t.Context(), scope, "other", Snapshot{}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"root", "child"} {
		if _, ok, _ := h.Load(t.Context(), scope, id); ok {
			t.Fatal("partial chain eviction", id)
		}
	}
	// A detached in-flight snapshot can reappear, but must not retain an evicted base.
	if err := h.Save(t.Context(), scope, "resumed", inflight); err != nil {
		t.Fatal(err)
	}
	got, ok, err := h.Load(t.Context(), scope, "resumed")
	if err != nil || !ok || !got.Pairs.sameMappings(inflight.Pairs) {
		t.Fatal("lost in-flight pairs", err)
	}
	if h.responses[responseKey{scope, "resumed"}].parent != nil {
		t.Fatal("retained evicted base")
	}
	checkMemoryAccounting(t, h)
}

func TestMemoryHistoryDeltaMetadataAndOwnership(t *testing.T) {
	h := NewMemoryHistory(time.Hour, 1<<20, time.Now)
	var s Snapshot
	s.Pairs.RememberAlias(domain.EntityTypeCity, map[string]string{"Alias": "Original", "Aliases": "Originals"})
	if err := h.Save(t.Context(), scope, "root", s); err != nil {
		t.Fatal(err)
	}
	s, _, _ = h.Load(t.Context(), scope, "root")
	source := PairSource{RuleID: "city", Origin: domain.Origin{ExchangeID: "turn"}}
	s.Pairs.Attribute("Alias", source)
	if err := h.Save(t.Context(), scope, "child", s); err != nil {
		t.Fatal(err)
	}
	s.Pairs.values["Alias"] = secret("caller mutation")
	got, _, _ := h.Load(t.Context(), scope, "child")
	if v, _ := got.Pairs.Lookup("Alias"); v.Reveal() != "Original" {
		t.Fatal("input shared")
	}
	if v, ok := got.Pairs.Source("Aliases"); !ok || v != source {
		t.Fatal("delta provenance lost")
	}
	root, _, _ := h.Load(t.Context(), scope, "root")
	if _, ok := root.Pairs.Source("Alias"); ok {
		t.Fatal("child metadata escaped into root")
	}
	checkMemoryAccounting(t, h)
}

func checkMemoryAccounting(t *testing.T, h *MemoryHistory) {
	t.Helper()
	var total int64
	for key, c := range h.chains {
		used := chainBytes(key) + pairsBytes(c.cache)
		if pairsBytes(c.cache) != c.cacheBytes {
			t.Fatal("cache accounting mismatch")
		}
		for id := range c.responses {
			n := h.responses[responseKey{key.scope, id}]
			used += snapshotBytes(key.scope, id, Snapshot{ChainID: n.chainID, Pairs: n.pairs})
		}
		for id := range c.renewals {
			used += 64 + int64(len(id))
		}
		if used != c.used {
			t.Fatalf("chain accounting: %d != %d", used, c.used)
		}
		total += used
	}
	if total != h.used || total > h.maxBytes {
		t.Fatalf("total accounting: %d != %d, max %d", total, h.used, h.maxBytes)
	}
}

func TestMemoryHistoryBaseHintBoundToOriginalScope(t *testing.T) {
	h := NewMemoryHistory(time.Hour, 1<<20, time.Now)
	var s Snapshot
	s.ChainID = "shared-name"
	addTurnPairs(&s, 0)
	other := scope
	other.Client = "other"
	for _, namespace := range []Scope{scope, other} {
		if err := h.Save(t.Context(), namespace, "same-id", s); err != nil {
			t.Fatal(err)
		}
	}
	loaded, _, _ := h.Load(t.Context(), scope, "same-id")
	addTurnPairs(&loaded, 1)
	if err := h.Save(t.Context(), other, "child", loaded); err != nil {
		t.Fatal(err)
	}
	if h.responses[responseKey{other, "child"}].parent != nil {
		t.Fatal("foreign hint reused a coincidentally matching local base")
	}
	got, ok, err := h.Load(t.Context(), other, "child")
	if err != nil || !ok || !got.Pairs.sameMappings(loaded.Pairs) {
		t.Fatal("foreign hint changed snapshot", err)
	}
}
