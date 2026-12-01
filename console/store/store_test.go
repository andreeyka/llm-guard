package store

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/store/storetest"
	"github.com/andreeyka/llm-guard/engine"
)

func TestContract(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) {
		storetest.Run(t, func(t *testing.T, clock func() time.Time) engine.StateStore {
			return openTest(t, filepath.Join(privateTempDir(t), "state.db"), keys(), clock)
		})
	})
	t.Run("memory", func(t *testing.T) {
		storetest.Run(t, func(t *testing.T, clock func() time.Time) engine.StateStore {
			s, err := engine.NewMemoryStore(engine.MemoryStoreOptions{MaxBytes: engine.DefaultMemoryStoreMaxBytes, TTL: time.Hour, Clock: clock})
			if err != nil {
				t.Fatal(err)
			}
			return s
		})
	})
}

type testKeys struct {
	current string
	keys    map[string][]byte
}

func (k *testKeys) IndexKey(context.Context) ([]byte, error) {
	return bytes.Repeat([]byte{99}, 32), nil
}

func (k *testKeys) Current(context.Context, engine.Scope) (StorageKey, error) {
	return StorageKey{ID: k.current, Bytes: k.keys[k.current]}, nil
}
func (k *testKeys) Lookup(_ context.Context, _ engine.Scope, id string) (StorageKey, error) {
	b, ok := k.keys[id]
	if !ok {
		return StorageKey{}, errors.New("missing")
	}
	return StorageKey{ID: id, Bytes: b}, nil
}
func keys() *testKeys { return &testKeys{"one", map[string][]byte{"one": bytes.Repeat([]byte{1}, 32)}} }

var scope = engine.Scope{Tenant: "tenant", Client: "client", Backend: "backend"}

func snapshot() engine.StateSnapshot {
	return engine.StateSnapshot{Pairs: []engine.ReplacementPair{{Marker: "marker", Original: "original-secret-unique", Source: engine.PairSource{RuleID: "rule", Origin: engine.Origin{ExchangeID: "exchange"}}}}}
}
func openTest(t *testing.T, path string, k *testKeys, now func() time.Time) *Store {
	t.Helper()
	s, err := Open(Options{Path: path, TTL: time.Hour, Keys: k, IndexKeys: k, Clock: now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestRoundTripRestartAndEncryption(t *testing.T) {
	path := filepath.Join(privateTempDir(t), "state.db")
	k := keys()
	s := openTest(t, path, k, nil)
	if err := s.Publish(t.Context(), scope, "parent", snapshot()); err != nil {
		t.Fatal(err)
	}
	p, ok, err := s.Load(t.Context(), scope, "parent")
	if err != nil || !ok || p.ChainID == "" || p.Pairs[0] != snapshot().Pairs[0] {
		t.Fatal("roundtrip", ok, err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTest(t, path, k, nil)
	p, ok, err = s.Load(t.Context(), scope, "parent")
	if err != nil || !ok || p.Pairs[0] != snapshot().Pairs[0] {
		t.Fatal("restart", ok, err)
	}
}

func TestPublishAndRenewSemantics(t *testing.T) {
	now := time.Unix(10000, 0)
	s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), keys(), func() time.Time { return now })
	if err := s.Publish(t.Context(), scope, "p", snapshot()); err != nil {
		t.Fatal(err)
	}
	p, _, _ := s.Load(t.Context(), scope, "p")
	now = now.Add(time.Minute)
	if err := s.Renew(t.Context(), scope, "p", "child", p); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour - time.Second)
	if err := s.Renew(t.Context(), scope, "p", "child", p); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	if _, ok, err := s.Load(t.Context(), scope, "p"); err != nil || ok {
		t.Fatal("renew retry extended TTL", err)
	}
	if err := s.Prune(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := s.Renew(t.Context(), scope, "p", "next", p); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.Load(t.Context(), scope, "p"); err != nil || !ok {
		t.Fatal("inflight parent lost", err)
	}
	if _, ok, err := s.Load(t.Context(), scope, "next"); err != nil || ok {
		t.Fatal("stored child", err)
	}
}
