package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine"
)

func TestBinaryStringsAndScope(t *testing.T) {
	s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), keys(), nil)
	p := snapshot()
	p.Pairs[0].Original = string([]byte{0, 255, 254, 1})
	p.Pairs[0].Marker = "m\x00\xff"
	a, b := scope, scope
	a.Tenant = "\xff"
	b.Tenant = "\xfe"
	if err := s.Publish(t.Context(), a, "p", p); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.Load(t.Context(), a, "p")
	if err != nil || !ok || got.Pairs[0] != p.Pairs[0] {
		t.Fatal("binary roundtrip", err)
	}
	if _, ok, err = s.Load(t.Context(), b, "p"); err != nil || ok {
		t.Fatal("distinct binary scopes collide", err)
	}
}

func TestNoPlaintextOnDisk(t *testing.T) {
	dir := privateTempDir(t)
	s := openTest(t, filepath.Join(dir, "state.db"), keys(), nil)
	if err := s.Publish(t.Context(), scope, "p", snapshot()); err != nil {
		t.Fatal(err)
	}
	check := func() {
		files, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			b, err := os.ReadFile(filepath.Join(dir, f.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(b, []byte(snapshot().Pairs[0].Original)) {
				t.Fatal("plaintext in", f.Name())
			}
			info, err := f.Info()
			if err != nil || info.Mode().Perm()&0077 != 0 {
				t.Fatal("unsafe file mode", f.Name(), err)
			}
		}
	}
	check()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	check()
}

func TestRotation(t *testing.T) {
	k := keys()
	s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), k, nil)
	if err := s.Publish(t.Context(), scope, "old", snapshot()); err != nil {
		t.Fatal(err)
	}
	old, _, _ := s.Load(t.Context(), scope, "old")
	k.keys["two"] = bytes.Repeat([]byte{2}, 32)
	k.current = "two"
	if err := s.Publish(t.Context(), scope, "new", old); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"old", "new"} {
		if _, ok, err := s.Load(t.Context(), scope, id); err != nil || !ok {
			t.Fatal(id, err)
		}
	}
	var epoch string
	if err := s.db.QueryRow("SELECT epoch FROM state_snapshots WHERE response=?", s.responseKey(scope, "new")).Scan(&epoch); err != nil || epoch != "two" {
		t.Fatal("new epoch", epoch, err)
	}
	delete(k.keys, "one")
	if _, ok, err := s.Load(t.Context(), scope, "old"); err != nil || !ok {
		t.Fatal("rewrap lost old snapshot", err)
	}
	if _, ok, err := s.Load(t.Context(), scope, "new"); err != nil || !ok {
		t.Fatal("new key", err)
	}
}

func TestTampering(t *testing.T) {
	for _, name := range []string{"ciphertext", "short", "wrong_type", "schema", "epoch", "response", "scope", "chain"} {
		t.Run(name, func(t *testing.T) {
			k := keys()
			k.keys["two"] = k.keys["one"]
			s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), k, nil)
			p := snapshot()
			p.ChainID = "original-chain"
			if err := s.Publish(t.Context(), scope, "p", p); err != nil {
				t.Fatal(err)
			}
			other := scope
			other.Tenant = "other"
			// Valid foreign-key destinations make substitutions reach authentication.
			for _, sc := range []engine.Scope{scope, other} {
				if err := s.transaction(t.Context(), func(tx *sql.Tx) error {
					for _, raw := range []string{"original-chain", "another"} {
						if err := s.extend(t.Context(), tx, sc, s.chainKey(sc, raw), time.Now()); err != nil {
							return err
						}
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			query := ""
			args := []any{}
			switch name {
			case "ciphertext":
				query = "UPDATE state_snapshots SET body=randomblob(length(body))"
			case "short":
				query = "UPDATE state_snapshots SET body=x'00'"
			case "wrong_type":
				query = "UPDATE state_snapshots SET body='текст'"
			case "schema":
				query = "UPDATE state_snapshots SET version=999"
			case "epoch":
				query = "UPDATE state_snapshots SET epoch='two'"
			case "response":
				query = "UPDATE state_snapshots SET response=?"
				args = []any{s.responseKey(scope, "swapped")}
			case "scope":
				query = "UPDATE state_snapshots SET scope=?,chain=?,response=?"
				args = []any{s.scopeKey(other), s.chainKey(other, p.ChainID), s.responseKey(other, "p")}
			case "chain":
				query = "UPDATE state_snapshots SET chain=?"
				args = []any{s.chainKey(scope, "another")}
			}
			if _, err := s.db.Exec(query, args...); err != nil {
				t.Fatal(err)
			}
			sc, id := scope, "p"
			if name == "scope" {
				sc = other
			}
			if name == "response" {
				id = "swapped"
			}
			if _, ok, err := s.Load(t.Context(), sc, id); err == nil || ok {
				t.Fatal("tampering accepted", err)
			}
		})
	}
}

func TestExpiryTamperingFailsClosed(t *testing.T) {
	for _, future := range []bool{false, true} {
		t.Run(fmt.Sprint(future), func(t *testing.T) {
			s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), keys(), nil)
			if err := s.Publish(t.Context(), scope, "p", snapshot()); err != nil {
				t.Fatal(err)
			}
			expiry := int64(0)
			if future {
				expiry = time.Now().Add(100 * time.Hour).UnixNano()
			}
			if _, err := s.db.Exec("UPDATE state_chains SET expires=?", expiry); err != nil {
				t.Fatal(err)
			}
			_, ok, err := s.Load(t.Context(), scope, "p")
			if ok || (future && err == nil) || (!future && err != nil) {
				t.Fatal("expiry decision", ok, err)
			}
			if !future {
				if err = s.Prune(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestRenewalTampering(t *testing.T) {
	s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), keys(), nil)
	if err := s.Publish(t.Context(), scope, "p", snapshot()); err != nil {
		t.Fatal(err)
	}
	p, _, _ := s.Load(t.Context(), scope, "p")
	if err := s.Renew(t.Context(), scope, "p", "child", p); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("UPDATE state_renewals SET completed=?", s.responseKey(scope, "other")); err != nil {
		t.Fatal(err)
	}
	if err := s.Renew(t.Context(), scope, "p", "other", p); err == nil {
		t.Fatal("forged idempotency record accepted")
	}
}

func TestConcurrentConnections(t *testing.T) {
	path := filepath.Join(privateTempDir(t), "state.db")
	a := openTest(t, path, keys(), nil)
	b := openTest(t, path, keys(), nil)
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s := []*Store{a, b}[i%2]
			errs <- s.Publish(t.Context(), scope, "same", snapshot())
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	p, ok, err := a.Load(t.Context(), scope, "same")
	if err != nil || !ok {
		t.Fatal(err)
	}
	errs = make(chan error, 64)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s := []*Store{a, b}[i%2]
			if i%2 == 0 {
				errs <- s.Publish(t.Context(), scope, fmt.Sprint(i), p)
			} else {
				errs <- s.Renew(t.Context(), scope, "same", fmt.Sprint(i), p)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	var count int
	if err := a.db.QueryRow("SELECT count(*) FROM state_snapshots").Scan(&count); err != nil || count != 17 {
		t.Fatal("lost update", count, err)
	}
}

func TestProcessRestart(t *testing.T) {
	if path := os.Getenv("LLMGUARD_S10_RESTART_DB"); path != "" {
		s, err := Open(Options{Path: path, TTL: time.Hour, Keys: keys(), IndexKeys: keys()})
		if err != nil {
			t.Fatal(err)
		}
		if err = s.Publish(t.Context(), scope, "p", snapshot()); err != nil {
			t.Fatal(err)
		}
		p, ok, err := s.Load(t.Context(), scope, "p")
		if err != nil || !ok {
			t.Fatal(err)
		}
		if err = s.Renew(t.Context(), scope, "p", "child", p); err != nil {
			t.Fatal(err)
		}
		// Deliberately bypass Close: parent must recover committed WAL after exit.
		os.Exit(0)
	}
	path := filepath.Join(privateTempDir(t), "state.db")
	cmd := exec.Command(os.Args[0], "-test.run=^TestProcessRestart$")
	cmd.Env = append(os.Environ(), "LLMGUARD_S10_RESTART_DB="+path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child: %v %s", err, out)
	}
	s := openTest(t, path, keys(), nil)
	p, ok, err := s.Load(t.Context(), scope, "p")
	if err != nil || !ok || p.Pairs[0] != snapshot().Pairs[0] {
		t.Fatal("process restart lost history", err)
	}
	var before, after int64
	if err = s.db.QueryRow("SELECT expires FROM state_chains").Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err = s.Renew(t.Context(), scope, "p", "child", p); err != nil {
		t.Fatal(err)
	}
	if err = s.db.QueryRow("SELECT expires FROM state_chains").Scan(&after); err != nil || before != after {
		t.Fatal("restart lost renewal idempotency", err)
	}
}

func TestLimitsAndValidation(t *testing.T) {
	cases := []struct {
		name     string
		alter    func(*Options)
		snapshot func() engine.StateSnapshot
	}{
		{"pair_count", func(o *Options) { o.MaxPairs = 1 }, func() engine.StateSnapshot {
			p := snapshot()
			p.Pairs = append(p.Pairs, engine.ReplacementPair{Marker: "second", Original: "second"})
			return p
		}},
		{"bytes", func(o *Options) { o.MaxSnapshotBytes = 16 }, snapshot},
		{"duplicate", func(o *Options) {}, func() engine.StateSnapshot { p := snapshot(); p.Pairs = append(p.Pairs, p.Pairs[0]); return p }},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			o := Options{Path: filepath.Join(privateTempDir(t), "state.db"), TTL: time.Hour, Keys: keys(), IndexKeys: keys()}
			tt.alter(&o)
			s, err := Open(o)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if s.Publish(t.Context(), scope, "p", tt.snapshot()) == nil {
				t.Fatal("limit/validation accepted")
			}
			if _, ok, err := s.Load(t.Context(), scope, "p"); err != nil || ok {
				t.Fatal("partial publish", err)
			}
		})
	}
}

func TestEntryLimitsRollback(t *testing.T) {
	s, err := Open(Options{Path: filepath.Join(privateTempDir(t), "state.db"), TTL: time.Hour, Keys: keys(), IndexKeys: keys(), MaxEntriesPerChain: 2, MaxEntriesPerScope: 3})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.Publish(t.Context(), scope, "p", snapshot()); err != nil {
		t.Fatal(err)
	}
	p, _, _ := s.Load(t.Context(), scope, "p")
	if err = s.Renew(t.Context(), scope, "p", "one", p); err != nil {
		t.Fatal(err)
	}
	if err = s.Renew(t.Context(), scope, "p", "two", p); !errors.Is(err, ErrLimit) {
		t.Fatal("chain cap", err)
	}
	if err = s.Publish(t.Context(), scope, "root2", snapshot()); err != nil {
		t.Fatal(err)
	}
	if err = s.Publish(t.Context(), scope, "root3", snapshot()); !errors.Is(err, ErrLimit) {
		t.Fatal("global cap", err)
	}
}

func TestRunLifecycle(t *testing.T) {
	s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), keys(), nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	s.Close()
	if err := s.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func FuzzDecode(f *testing.F) {
	s := &Store{opts: Options{MaxPairs: 1000, MaxSnapshotBytes: 1 << 20}}
	p := snapshot()
	p.ChainID = "chain"
	encoded, _ := s.encode(p)
	f.Add(encoded)
	f.Add([]byte{0, 0, 0, 1, 255, 255, 255, 255})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		p, err := s.decode(b)
		if err == nil {
			again, err := s.encode(p)
			if err != nil || !bytes.Equal(again, b) {
				t.Fatal("codec not exact")
			}
		}
	})
}

func BenchmarkSnapshot(b *testing.B) {
	for _, n := range []int{1000, 10000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			p := engine.StateSnapshot{ChainID: "chain", Pairs: make([]engine.ReplacementPair, n)}
			for i := range p.Pairs {
				p.Pairs[i] = engine.ReplacementPair{Marker: fmt.Sprint("marker-", i), Original: "synthetic-secret-for-benchmark"}
			}
			s, err := Open(Options{Path: filepath.Join(privateTempDir(b), "state.db"), TTL: time.Hour, Keys: keys(), IndexKeys: keys(), MaxEntriesPerScope: 1000000, MaxEntriesPerChain: 1000000})
			if err != nil {
				b.Fatal(err)
			}
			defer s.Close()
			nextID := 0
			b.Run("Publish", func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					nextID++
					if err := s.Publish(b.Context(), scope, fmt.Sprint(nextID), p); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run("Load", func(b *testing.B) {
				if err := s.Publish(b.Context(), scope, "load", p); err != nil {
					b.Fatal(err)
				}
				b.ResetTimer()
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					if _, ok, err := s.Load(b.Context(), scope, "load"); err != nil || !ok {
						b.Fatal(err)
					}
				}
			})
		})
	}
}
