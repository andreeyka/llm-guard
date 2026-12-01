package store

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestExpiredOtherScopeDoesNotBlockWrites(t *testing.T) {
	for _, tamper := range []bool{false, true} {
		t.Run(map[bool]string{false: "retired-key", true: "tampered-expiry"}[tamper], func(t *testing.T) {
			now := time.Unix(10000, 0)
			k := keys()
			s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), k, func() time.Time { return now })
			if err := s.Publish(t.Context(), scope, "expired", snapshot()); err != nil {
				t.Fatal(err)
			}
			now = now.Add(2 * time.Hour)
			if tamper {
				if _, err := s.db.Exec("UPDATE state_chains SET expires=0"); err != nil {
					t.Fatal(err)
				}
			} else {
				k.keys["two"] = make([]byte, 32)
				k.current = "two"
				delete(k.keys, "one")
			}
			other := scope
			other.Tenant = "unrelated"
			if err := s.Publish(t.Context(), other, "live", snapshot()); err != nil {
				t.Fatal("unrelated publish blocked", err)
			}
			p, _, err := s.Load(t.Context(), other, "live")
			if err != nil {
				t.Fatal(err)
			}
			if err = s.Renew(t.Context(), other, "live", "child", p); err != nil {
				t.Fatal("unrelated renew blocked", err)
			}
			if err = s.Prune(t.Context()); err != nil {
				t.Fatal("cleanup needs expired key", err)
			}
		})
	}
}

func TestRotationConverges(t *testing.T) {
	for _, method := range []string{"publish", "renew", "background"} {
		t.Run(method, func(t *testing.T) {
			now := time.Unix(10000, 0)
			k := keys()
			s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), k, func() time.Time { return now })
			if err := s.Publish(t.Context(), scope, "p", snapshot()); err != nil {
				t.Fatal(err)
			}
			p, _, _ := s.Load(t.Context(), scope, "p")
			if err := s.Renew(t.Context(), scope, "p", "child", p); err != nil {
				t.Fatal(err)
			}
			var deadline int64
			s.db.QueryRow("SELECT expires FROM state_chains").Scan(&deadline)
			k.current = "two"
			k.keys["two"] = bytes.Repeat([]byte{2}, 32)
			now = now.Add(time.Minute)
			var err error
			switch method {
			case "publish":
				err = s.Publish(t.Context(), scope, "p", p)
			case "renew":
				err = s.Renew(t.Context(), scope, "p", "child", p)
			case "background":
				err = s.Rewrap(t.Context())
			}
			if err != nil {
				t.Fatal(err)
			}
			refs, err := s.EpochReferences(t.Context())
			if err != nil || refs["one"] != 0 || refs["two"] != 3 {
				t.Fatal("rotation did not finish", refs, err)
			}
			var got int64
			s.db.QueryRow("SELECT expires FROM state_chains").Scan(&got)
			if got != deadline {
				t.Fatal("rewrap renewed TTL")
			}
			delete(k.keys, "one")
			if _, ok, err := s.Load(t.Context(), scope, "p"); err != nil || !ok {
				t.Fatal("retirement broke live chain", err)
			}
			now = now.Add(time.Hour)
			if err = s.Prune(t.Context()); err != nil {
				t.Fatal(err)
			}
			refs, err = s.EpochReferences(t.Context())
			if err != nil || len(refs) != 0 {
				t.Fatal("stale epoch counters", refs, err)
			}
		})
	}
}

type otherIndexKey struct{}

func (otherIndexKey) IndexKey(context.Context) ([]byte, error) { return make([]byte, 32), nil }

func TestWrongIndexKeyRefused(t *testing.T) {
	path := filepath.Join(privateTempDir(t), "state.db")
	s := openTest(t, path, keys(), nil)
	s.Close()
	if bad, err := Open(Options{Path: path, TTL: time.Hour, Keys: keys(), IndexKeys: otherIndexKey{}}); !errors.Is(err, ErrKeyUnavailable) {
		if bad != nil {
			bad.Close()
		}
		t.Fatal("wrong index key accepted", err)
	}
}

func TestRewrapFailureRollsBackEpochCounters(t *testing.T) {
	k := keys()
	s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), k, nil)
	if err := s.Publish(t.Context(), scope, "p", snapshot()); err != nil {
		t.Fatal(err)
	}
	p, _, _ := s.Load(t.Context(), scope, "p")
	if err := s.Publish(t.Context(), scope, "child", p); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("UPDATE state_snapshots SET body=zeroblob(30) WHERE response=?", s.responseKey(scope, "child")); err != nil {
		t.Fatal(err)
	}
	k.current = "two"
	k.keys["two"] = bytes.Repeat([]byte{2}, 32)
	if err := s.Rewrap(t.Context()); !errors.Is(err, ErrCorrupt) {
		t.Fatal("corrupt rewrap", err)
	}
	refs, err := s.EpochReferences(t.Context())
	if err != nil || refs["one"] != 3 || refs["two"] != 0 {
		t.Fatal("partial rotation committed", refs, err)
	}
}

func TestMetadataBlindIndexes(t *testing.T) {
	dir := privateTempDir(t)
	s := openTest(t, filepath.Join(dir, "state.db"), keys(), nil)
	sc := scope
	sc.Tenant = "private-tenant-identifier"
	sc.Client = "private-client-identifier"
	sc.Backend = "private-credential-identifier"
	p := snapshot()
	p.ChainID = "private-chain-identifier"
	id := "private-response-identifier"
	if err := s.Publish(t.Context(), sc, id, p); err != nil {
		t.Fatal(err)
	}
	if err := s.Renew(t.Context(), sc, id, "private-child-identifier", p); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		body, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{sc.Tenant, sc.Client, sc.Backend, p.ChainID, id, "private-child-identifier", p.Pairs[0].Original} {
			if bytes.Contains(body, []byte(secret)) {
				t.Fatal("plaintext metadata on disk", f.Name())
			}
		}
	}
	if got, ok, err := s.Load(t.Context(), sc, id); err != nil || !ok || got.ChainID != p.ChainID {
		t.Fatal("metadata restore", err)
	}
}

func TestQuotaIsPerScopeAndCountersReclaim(t *testing.T) {
	now := time.Unix(10000, 0)
	s, err := Open(Options{Path: filepath.Join(privateTempDir(t), "state.db"), TTL: time.Hour, Keys: keys(), IndexKeys: keys(), MaxEntriesPerScope: 2, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, id := range []string{"a", "b"} {
		if err = s.Publish(t.Context(), scope, id, snapshot()); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.Publish(t.Context(), scope, "c", snapshot()); !errors.Is(err, ErrLimit) {
		t.Fatal("scope quota", err)
	}
	other := scope
	other.Tenant = "other"
	if err = s.Publish(t.Context(), other, "a", snapshot()); err != nil {
		t.Fatal("cross-scope quota", err)
	}
	var n int
	if err = s.db.QueryRow("SELECT entries FROM state_scopes WHERE scope=?", s.scopeKey(scope)).Scan(&n); err != nil || n != 2 {
		t.Fatal("counter", n, err)
	}
	now = now.Add(time.Hour)
	if err = s.Prune(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err = s.Publish(t.Context(), scope, "c", snapshot()); err != nil {
		t.Fatal("expired quota not reclaimed", err)
	}
}

func TestMaintenanceContinuesAfterCorruptLiveChain(t *testing.T) {
	k := keys()
	var reports atomic.Int64
	s, err := Open(Options{Path: filepath.Join(privateTempDir(t), "state.db"), TTL: time.Hour, Keys: k, IndexKeys: k, CleanupInterval: 5 * time.Millisecond, OnMaintenanceError: func(error) { reports.Add(1) }})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.Publish(t.Context(), scope, "broken", snapshot()); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("UPDATE state_chains SET proof=zeroblob(32)"); err != nil {
		t.Fatal(err)
	}
	other := scope
	other.Tenant = "other"
	if err = s.Publish(t.Context(), other, "p", snapshot()); err != nil {
		t.Fatal(err)
	}
	k.current = "two"
	k.keys["two"] = bytes.Repeat([]byte{2}, 32)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	poll := time.NewTicker(time.Millisecond)
	defer poll.Stop()
	for reports.Load() < 2 {
		select {
		case <-deadline.C:
			t.Fatal("Run stopped retrying")
		case err := <-done:
			t.Fatal("Run exited", err)
		case <-poll.C:
		}
	}
	cancel()
	if err = <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	var epoch string
	if err = s.db.QueryRow("SELECT epoch FROM state_snapshots WHERE scope=?", s.scopeKey(other)).Scan(&epoch); err != nil || epoch != "two" {
		t.Fatal("bad chain blocked unrelated rewrap", epoch, err)
	}
}

func TestLoadDoesNotWaitForWriter(t *testing.T) {
	s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), keys(), nil)
	if err := s.Publish(t.Context(), scope, "p", snapshot()); err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if _, ok, err := s.Load(ctx, scope, "p"); err != nil || !ok {
		t.Fatal("reader blocked behind writer", err)
	}
}

func TestReadersAreReadOnly(t *testing.T) {
	s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), keys(), nil)
	if _, err := s.readDB.Exec("DELETE FROM state_chains"); err == nil {
		t.Fatal("reader connection permits mutation")
	}
}

func TestOpenExistingDoesNotWaitForWriter(t *testing.T) {
	path := filepath.Join(privateTempDir(t), "state.db")
	s := openTest(t, path, keys(), nil)
	tx, err := s.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	opened, err := Open(Options{Path: path, TTL: time.Hour, Keys: keys(), IndexKeys: keys()})
	if err != nil {
		t.Fatal("existing schema open took writer lock", err)
	}
	opened.Close()
}

func TestExpiryBoundaryCannotSkipAuthentication(t *testing.T) {
	start := time.Unix(10000, 0)
	advance := false
	calls := 0
	s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), keys(), func() time.Time {
		if advance {
			calls++
			if calls > 1 {
				return start.Add(2 * time.Hour)
			}
		}
		return start
	})
	if err := s.Publish(t.Context(), scope, "p", snapshot()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("UPDATE state_chains SET proof=zeroblob(32)"); err != nil {
		t.Fatal(err)
	}
	advance = true
	if _, ok, err := s.Load(t.Context(), scope, "p"); !errors.Is(err, ErrCorrupt) || ok {
		t.Fatal("clock boundary skipped authentication", ok, err)
	}
}

func BenchmarkLoadWithWriter(b *testing.B) {
	s, err := Open(Options{Path: filepath.Join(privateTempDir(b), "state.db"), TTL: time.Hour, Keys: keys(), IndexKeys: keys(), MaxEntriesPerScope: 1000000})
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	if err = s.Publish(b.Context(), scope, "read", snapshot()); err != nil {
		b.Fatal(err)
	}
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			if err := s.Publish(b.Context(), scope, fmt.Sprint(i), snapshot()); err != nil {
				done <- err
				return
			}
		}
	}()
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, ok, err := s.Load(b.Context(), scope, "read"); err != nil || !ok {
				b.Error(err)
				return
			}
		}
	})
	b.StopTimer()
	close(stop)
	if err := <-done; err != nil {
		b.Fatal(err)
	}
}

func TestConcurrentRenewAndPrune(t *testing.T) {
	now := time.Unix(10000, 0)
	s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), keys(), func() time.Time { return now })
	if err := s.Publish(t.Context(), scope, "p", snapshot()); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		p, ok, err := s.Load(t.Context(), scope, "p")
		if err != nil || !ok {
			t.Fatal(err)
		}
		now = now.Add(time.Hour)
		var wg sync.WaitGroup
		errs := make(chan error, 2)
		wg.Add(2)
		go func() { defer wg.Done(); errs <- s.Renew(t.Context(), scope, "p", fmt.Sprint(i), p) }()
		go func() { defer wg.Done(); errs <- s.Prune(t.Context()) }()
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestMultiprocessCrash: two processes write the same database, then the
// child is killed while it writes in a loop. The writers take turns by a
// handshake over the child's stdin/stdout: a child that re-takes the write
// lock in a tight loop starves the other writer past the busy timeout on a
// loaded machine, which is SQLite's documented behaviour, not what this
// test is about.
func TestMultiprocessCrash(t *testing.T) {
	if path := os.Getenv("S10_CRASH_DB"); path != "" {
		s := openTest(t, path, keys(), nil)
		in := bufio.NewScanner(os.Stdin)
		fmt.Println("READY")
		for i := 0; in.Scan(); i++ {
			switch in.Text() {
			case "one":
				if err := s.Publish(t.Context(), scope, fmt.Sprint("child-", i), snapshot()); err != nil {
					t.Fatal(err)
				}
				fmt.Println("DONE")
			case "loop":
				for j := 0; ; j++ {
					if err := s.Publish(t.Context(), scope, fmt.Sprint("child-loop-", j), snapshot()); err != nil {
						t.Fatal(err)
					}
					if j == 0 {
						fmt.Println("LOOPING")
					}
				}
			}
		}
		return
	}
	path := filepath.Join(privateTempDir(t), "state.db")
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestMultiprocessCrash$")
	cmd.Env = append(os.Environ(), "S10_CRASH_DB="+path)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	scanner := bufio.NewScanner(stdout)
	expect := func(line string) {
		t.Helper()
		if !scanner.Scan() || scanner.Text() != line {
			t.Fatalf("child: want %s, got %q %v", line, scanner.Text(), scanner.Err())
		}
	}
	expect("READY")
	s := openTest(t, path, keys(), nil)
	for i := 0; i < 8; i++ {
		if _, err = fmt.Fprintln(stdin, "one"); err != nil {
			t.Fatal(err)
		}
		expect("DONE")
		if err = s.Publish(t.Context(), scope, fmt.Sprint("parent-", i), snapshot()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = fmt.Fprintln(stdin, "loop"); err != nil {
		t.Fatal(err)
	}
	expect("LOOPING")
	if err = cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err = cmd.Wait(); err == nil {
		t.Fatal("writer was not killed")
	}
	var integrity string
	if err = s.db.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatal("crash corruption", integrity, err)
	}
	var entries, actual, refs, actualRefs int
	if err = s.db.QueryRow("SELECT entries FROM state_scopes WHERE scope=?", s.scopeKey(scope)).Scan(&entries); err != nil {
		t.Fatal(err)
	}
	if err = s.db.QueryRow("SELECT (SELECT count(*) FROM state_snapshots)+(SELECT count(*) FROM state_renewals)").Scan(&actual); err != nil {
		t.Fatal(err)
	}
	if entries != actual {
		t.Fatal("partial quota counter", entries, actual)
	}
	if err = s.db.QueryRow("SELECT sum(refs) FROM state_epochs").Scan(&refs); err != nil {
		t.Fatal(err)
	}
	if err = s.db.QueryRow("SELECT (SELECT count(*) FROM state_chains)+(SELECT count(*) FROM state_snapshots)+(SELECT count(*) FROM state_renewals)").Scan(&actualRefs); err != nil {
		t.Fatal(err)
	}
	if refs != actualRefs {
		t.Fatal("partial epoch counter", refs, actualRefs)
	}
	for i := 0; i < 8; i++ {
		for _, id := range []string{fmt.Sprint("parent-", i), fmt.Sprint("child-", i)} {
			if _, ok, err := s.Load(t.Context(), scope, id); err != nil || !ok {
				t.Fatal("committed row lost", id, err)
			}
		}
	}
}
