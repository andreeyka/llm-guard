package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine"
)

func TestAliasAndProvenance(t *testing.T) {
	s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), keys(), nil)
	p := engine.StateSnapshot{Pairs: []engine.ReplacementPair{
		{Marker: "Веларск", Original: "Минск", AliasType: "city", Group: "Веларск", Source: engine.PairSource{RuleID: "city", EntityType: "city", Origin: engine.Origin{ExchangeID: "ex", OccurrenceID: "occ", RuleVersion: "v1"}}},
		{Marker: "Веларске", Original: "Минске", AliasType: "city", Group: "Веларск"},
	}}
	if err := s.Publish(t.Context(), scope, "p", p); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.Load(t.Context(), scope, "p")
	if err != nil || !ok {
		t.Fatal(err)
	}
	for i := range p.Pairs {
		if p.Pairs[i] != got.Pairs[i] {
			t.Fatal("alias/provenance changed")
		}
	}
	p.Pairs[0].Source.Origin.ExchangeID = "ignored"
	if err = s.Publish(t.Context(), scope, "p", p); err != nil {
		t.Fatal(err)
	}
	p.Pairs[0].Group = "another"
	if err = s.Publish(t.Context(), scope, "p", p); !errors.Is(err, ErrConflict) {
		t.Fatal("alias group conflict", err)
	}
}

func TestBackgroundCleanupPreservesDetachedSnapshot(t *testing.T) {
	var tick atomic.Int64
	tick.Store(time.Now().UnixNano())
	s, err := Open(Options{Path: filepath.Join(privateTempDir(t), "state.db"), TTL: time.Hour, Keys: keys(), IndexKeys: keys(), Clock: func() time.Time { return time.Unix(0, tick.Load()) }, CleanupInterval: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.Publish(t.Context(), scope, "p", snapshot()); err != nil {
		t.Fatal(err)
	}
	p, _, _ := s.Load(t.Context(), scope, "p")
	tick.Add(int64(time.Hour))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	poll := time.NewTicker(time.Millisecond)
	defer poll.Stop()
loop:
	for {
		select {
		case <-deadline.C:
			t.Fatal("background cleanup did not delete expired row")
		case err := <-done:
			t.Fatal("cleanup stopped", err)
		case <-poll.C:
			var n int
			if err := s.db.QueryRow("SELECT count(*) FROM state_snapshots").Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n == 0 {
				break loop
			}
		}
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err = s.Renew(t.Context(), scope, "p", "child", p); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := s.Load(t.Context(), scope, "p"); err != nil || !ok || got.Pairs[0] != p.Pairs[0] {
		t.Fatal("detached snapshot lost", err)
	}
}

func TestInvalidOptionsAndFiles(t *testing.T) {
	for _, mutate := range []func(*Options){func(o *Options) { o.TTL = 0 }, func(o *Options) { o.Keys = nil }, func(o *Options) { o.MaxPairs = -1 }, func(o *Options) { o.MaxSnapshotBytes = 1 }, func(o *Options) { o.CleanupInterval = -1 }} {
		o := Options{Path: filepath.Join(privateTempDir(t), "state.db"), TTL: time.Hour, Keys: keys(), IndexKeys: keys()}
		mutate(&o)
		if s, err := Open(o); err == nil {
			s.Close()
			t.Fatal("invalid option accepted")
		}
	}
	path := filepath.Join(privateTempDir(t), "state.db")
	if err := os.WriteFile(path, []byte("not a SQLite database"), 0600); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(Options{Path: path, TTL: time.Hour, Keys: keys(), IndexKeys: keys()}); err == nil {
		s.Close()
		t.Fatal("corrupt file accepted")
	}
	path = filepath.Join(privateTempDir(t), "unsafe.db")
	if err := os.WriteFile(path, nil, 0644); err != nil {
		t.Fatal(err)
	}
	os.Chmod(path, 0644)
	if s, err := Open(Options{Path: path, TTL: time.Hour, Keys: keys(), IndexKeys: keys()}); err == nil {
		s.Close()
		t.Fatal("world readable database accepted")
	}
}

func TestUnknownSchemaAndOversizedCiphertext(t *testing.T) {
	path := filepath.Join(privateTempDir(t), "state.db")
	s := openTest(t, path, keys(), nil)
	if err := s.Publish(t.Context(), scope, "p", snapshot()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("UPDATE state_snapshots SET body=zeroblob(?)", s.opts.MaxSnapshotBytes+29); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.Load(t.Context(), scope, "p"); !errors.Is(err, ErrCorrupt) || ok {
		t.Fatal("oversized ciphertext", err)
	}
	if _, err := s.db.Exec("UPDATE state_meta SET version=999"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if reopened, err := Open(Options{Path: path, TTL: time.Hour, Keys: keys(), IndexKeys: keys()}); !errors.Is(err, ErrVersion) {
		if reopened != nil {
			reopened.Close()
		}
		t.Fatal("unknown schema", err)
	}
}

func TestConcurrentConflictHasOneWinner(t *testing.T) {
	path := filepath.Join(privateTempDir(t), "state.db")
	stores := []*Store{openTest(t, path, keys(), nil), openTest(t, path, keys(), nil)}
	start := make(chan struct{})
	results := make(chan error, 2)
	for i, s := range stores {
		go func(i int, s *Store) {
			<-start
			p := snapshot()
			if i == 1 {
				p.Pairs[0].Original = "different"
			}
			results <- s.Publish(t.Context(), scope, "p", p)
		}(i, s)
	}
	close(start)
	a, b := <-results, <-results
	if !((a == nil && errors.Is(b, ErrConflict)) || (b == nil && errors.Is(a, ErrConflict))) {
		t.Fatal("not atomic", a, b)
	}
}

func TestInvalidKeysRollback(t *testing.T) {
	for _, key := range [][]byte{nil, make([]byte, 31), make([]byte, 33)} {
		k := keys()
		k.keys["one"] = key
		s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), k, nil)
		if err := s.Publish(t.Context(), scope, "p", snapshot()); !errors.Is(err, ErrKeyUnavailable) {
			t.Fatal(err)
		}
		var n int
		if err := s.db.QueryRow("SELECT count(*) FROM state_chains").Scan(&n); err != nil || n != 0 {
			t.Fatal("partial commit", err)
		}
	}
}
