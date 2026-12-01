package engine_test

import (
	"errors"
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
