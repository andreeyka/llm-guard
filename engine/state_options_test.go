package engine_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine"
)

func TestMemoryStoreRequiresMaxBytes(t *testing.T) {
	_, err := engine.NewMemoryStore(engine.MemoryStoreOptions{TTL: time.Hour})
	var f *engine.Fault
	if !errors.As(err, &f) || f.Code != engine.CodeInvalidOptions {
		t.Fatalf("expected invalid options, got %v", err)
	}
}

func TestMemoryStoreOversizeReturnsHistoryFault(t *testing.T) {
	s, err := engine.NewMemoryStore(engine.MemoryStoreOptions{TTL: time.Hour, MaxBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	err = s.Publish(t.Context(), engine.Scope{Tenant: "t", Client: "c", Backend: "b"}, "r", engine.StateSnapshot{Pairs: []engine.ReplacementPair{{Marker: "m", Original: strings.Repeat("x", 2048)}}})
	var f *engine.Fault
	if !errors.As(err, &f) || f.Code != engine.CodeHistory {
		t.Fatalf("expected history fault, got %v", err)
	}
}

func TestMemoryStoreEvictedParentFailsClosed(t *testing.T) {
	s, err := engine.NewMemoryStore(engine.MemoryStoreOptions{TTL: time.Hour, MaxBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"evicted", "second", "third", "fourth"} {
		if err := s.Publish(bg, scope, id, engine.StateSnapshot{}); err != nil {
			t.Fatal(err)
		}
	}
	w := newWorld(t, withDeps(func(d *engine.Dependencies) { d.State = s }))
	x := w.begin(engine.OpenAIResponses, false)
	fault(t, x.Mask(bg, doc(engine.OpenAIResponses, responsesRequest("hi", "evicted"))).Fault, engine.CodeMissingParent)
}

func TestMemoryStorePreservesDeltaBaseAcrossPublicBoundary(t *testing.T) {
	store, err := engine.NewMemoryStore(engine.MemoryStoreOptions{TTL: time.Hour, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	var snapshot engine.StateSnapshot
	for turn := 0; turn < 200; turn++ {
		for pair := 0; pair < 5; pair++ {
			id := fmt.Sprintf("pair-%d-%d", turn, pair)
			snapshot.Pairs = append(snapshot.Pairs, engine.ReplacementPair{Marker: id, Original: id + "-original"})
		}
		id := fmt.Sprint(turn)
		if err := store.Publish(t.Context(), scope, id, snapshot); err != nil {
			t.Fatalf("turn %d: %v", turn, err)
		}
		var ok bool
		snapshot, ok, err = store.Load(t.Context(), scope, id)
		if err != nil || !ok || len(snapshot.Pairs) != 5*(turn+1) {
			t.Fatalf("turn %d: load %v", turn, err)
		}
	}
	old, ok, err := store.Load(t.Context(), scope, "5")
	if err != nil || !ok || len(old.Pairs) != 30 {
		t.Fatal("old public snapshot changed", err)
	}
}
