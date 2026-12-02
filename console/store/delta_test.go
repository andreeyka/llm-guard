package store

import (
	"bufio"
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

	"github.com/andreeyka/llm-guard/console/internal/sqlitefile"
	"github.com/andreeyka/llm-guard/engine"
)

func TestDeltaBranching(t *testing.T) {
	s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), keys(), nil)
	deltaTurns(t, s, 8)
	for i := 0; i < 2; i++ {
		p := turnPairs(deltaLoad(t, s, "2"), 100+i)
		id := fmt.Sprintf("branch-%d", i)
		if err := s.Publish(t.Context(), scope, id, p); err != nil {
			t.Fatal(err)
		}
		assertPairs(t, deltaLoad(t, s, id), p)
		base, d := nodeDepth(t, s, id)
		if base.String != s.responseKey(scope, "2") || d != 3 {
			t.Fatal(base, d)
		}
	}
	assertTurns(t, deltaLoad(t, s, "7"), 8)
}

func TestDeltaOptionsAndReadLimits(t *testing.T) {
	for _, depth := range []int{-1, 65537, 11} {
		s, err := Open(Options{Path: filepath.Join(privateTempDir(t), "state.db"), TTL: time.Hour, Keys: keys(), IndexKeys: keys(), MaxEntriesPerChain: 10, MaxDeltaDepth: depth})
		if !errors.Is(err, ErrInvalid) {
			if s != nil {
				s.Close()
			}
			t.Fatal(depth, err)
		}
	}
	s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), keys(), nil)
	deltaTurns(t, s, 4)
	for _, kind := range []string{"pairs", "bytes"} {
		t.Run(kind, func(t *testing.T) {
			old := s.opts
			defer func() { s.opts = old }()
			if kind == "pairs" {
				s.opts.MaxPairs = 8
			} else {
				s.opts.MaxSnapshotBytes = 1000
			}
			if _, ok, err := s.Load(t.Context(), scope, "3"); ok || !errors.Is(err, ErrCorrupt) {
				t.Fatal(ok, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.Publish(ctx, scope, "canceled", deltaLoad(t, s, "3")); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestDeltaMultiprocess(t *testing.T) {
	if path := os.Getenv("CO10_CRASH_DB"); path != "" {
		s := openTest(t, path, keys(), nil)
		s.opts.MaxDeltaDepth = 1024
		p := engine.StateSnapshot{}
		for i := 0; ; i++ {
			if i > 0 {
				p = deltaLoad(t, s, fmt.Sprint(i-1))
			}
			if err := s.Publish(t.Context(), scope, fmt.Sprint(i), turnPairs(p, i)); err != nil {
				t.Fatal(err)
			}
			if i == 19 {
				fmt.Println("READY")
			}
		}
	}
	path := filepath.Join(privateTempDir(t), "state.db")
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDeltaMultiprocess$")
	cmd.Env = append(os.Environ(), "CO10_CRASH_DB="+path)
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
	scan := bufio.NewScanner(stdout)
	if !scan.Scan() || scan.Text() != "READY" {
		t.Fatalf("child readiness: %q %v", scan.Text(), scan.Err())
	}
	if err = cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	cmd.Wait()
	s := openTest(t, path, keys(), nil)
	var n int
	if err = s.db.QueryRow("SELECT count(*) FROM state_snapshots").Scan(&n); err != nil || n < 20 {
		t.Fatal(n, err)
	}
	for i := 0; i < n; i++ {
		assertTurns(t, deltaLoad(t, s, fmt.Sprint(i)), i+1)
		_, d := nodeDepth(t, s, fmt.Sprint(i))
		if d != i {
			t.Fatalf("depth %d=%d", i, d)
		}
	}
}

func nodeDepth(t *testing.T, s *Store, id string) (sql.NullString, int) {
	t.Helper()
	var base sql.NullString
	var depth int
	if err := s.db.QueryRow("SELECT base,depth FROM state_snapshots WHERE scope=? AND response=?", s.scopeKey(scope), s.responseKey(scope, id)).Scan(&base, &depth); err != nil {
		t.Fatal(err)
	}
	return base, depth
}
func TestDeltaDepthLimit(t *testing.T) {
	path := filepath.Join(privateTempDir(t), "state.db")
	k := keys()
	o := Options{Path: path, TTL: time.Hour, Keys: k, IndexKeys: k, MaxDeltaDepth: 8}
	s, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	deltaTurns(t, s, 12)
	for _, i := range []int{8, 9, 11} {
		_, d := nodeDepth(t, s, fmt.Sprint(i))
		if d != i%9 {
			t.Fatalf("depth %d=%d", i, d)
		}
	}
	s.Close()
	o.MaxDeltaDepth = 4
	s, err = Open(o)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	assertTurns(t, deltaLoad(t, s, "8"), 9)
}

func TestDeltaDefaultCheckpoint(t *testing.T) {
	s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), keys(), nil)
	if s.opts.MaxDeltaDepth != 32 {
		t.Fatal(s.opts.MaxDeltaDepth)
	}
	deltaTurns(t, s, 70)
	for _, i := range []int{32, 33, 65, 66, 69} {
		_, d := nodeDepth(t, s, fmt.Sprint(i))
		if d != i%33 {
			t.Fatalf("depth %d=%d", i, d)
		}
		assertTurns(t, deltaLoad(t, s, fmt.Sprint(i)), i+1)
	}
}
func TestDeltaHintUntrusted(t *testing.T) {
	for _, kind := range []string{"scope", "other-chain", "missing", "original", "provenance", "deleted", "other-scope", "same-raw-id", "expired", "corrupt", "key"} {
		t.Run(kind, func(t *testing.T) {
			now := time.Now()
			k := keys()
			s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), k, func() time.Time { return now })
			deltaTurns(t, s, 2)
			p := deltaLoad(t, s, "1")
			switch kind {
			case "scope", "other-scope":
				other := scope
				other.Client = "other"
				p = p.WithBase(other, "1")
				if kind == "scope" {
					q := p
					q.Pairs = turnPairs(engine.StateSnapshot{}, 90).Pairs
					if err := s.Publish(t.Context(), other, "1", q); err != nil {
						t.Fatal(err)
					}
				}
			case "same-raw-id":
				other := scope
				other.Client = "other"
				q := turnPairs(engine.StateSnapshot{ChainID: p.ChainID}, 90)
				if err := s.Publish(t.Context(), other, "1", q); err != nil {
					t.Fatal(err)
				}
				p = q.WithBase(scope, "1")
			case "other-chain":
				p.ChainID = "different"
				p = p.WithBase(scope, "1")
			case "missing":
				p = p.WithBase(scope, "missing")
			case "original":
				p.Pairs[0].Original = "changed"
			case "provenance":
				p.Pairs[0].Source.Origin.RuleVersion = "changed"
			case "deleted":
				p.Pairs = p.Pairs[1:]
			case "expired":
				now = now.Add(time.Hour)
			case "corrupt":
				if _, err := s.db.Exec("UPDATE state_snapshots SET body=zeroblob(length(body))"); err != nil {
					t.Fatal(err)
				}
			case "key":
				delete(k.keys, "one")
				k.current = "two"
				k.keys["two"] = bytes.Repeat([]byte{2}, 32)
			}
			// Isolate hint fallback: Publish still must authenticate/rotate the chain.
			if kind == "key" {
				err := s.transaction(t.Context(), func(tx *sql.Tx) error {
					base, d, pairs, err := s.delta(t.Context(), tx, scope, p, now)
					if err != nil {
						return err
					}
					if base != "" || d != 0 {
						t.Fatal("missing key used as base")
					}
					assertPairs(t, engine.StateSnapshot{Pairs: pairs}, p)
					return nil
				})
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err := s.Publish(t.Context(), scope, "child", p); err != nil {
				t.Fatal(err)
			}
			base, d := nodeDepth(t, s, "child")
			if base.Valid || d != 0 {
				t.Fatal("untrusted hint used")
			}
			assertPairs(t, deltaLoad(t, s, "child"), p)
		})
	}
}
func TestDeltaTampering(t *testing.T) {
	for _, query := range []string{
		"UPDATE state_snapshots SET base=response WHERE response=?",
		"UPDATE state_snapshots SET depth=0 WHERE response=?",
		"UPDATE state_snapshots SET base=(SELECT response FROM state_snapshots WHERE depth=0) WHERE response=?",
		"DELETE FROM state_snapshots WHERE depth=1 AND response!=?",
		"UPDATE state_snapshots SET chain='foreign' WHERE response=?",
	} {
		t.Run(query, func(t *testing.T) {
			s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), keys(), nil)
			deltaTurns(t, s, 3)
			if _, err := s.db.Exec("PRAGMA foreign_keys=OFF"); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.Exec(query, s.responseKey(scope, "2")); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			_, ok, err := s.Load(ctx, scope, "2")
			if ok || !errors.Is(err, ErrCorrupt) {
				t.Fatalf("tamper accepted: %v %v", ok, err)
			}
		})
	}
}

func TestDeltaBodyCannotMoveBetweenChains(t *testing.T) {
	s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), keys(), nil)
	deltaTurns(t, s, 2)
	if err := s.Publish(t.Context(), scope, "other-root", snapshot()); err != nil {
		t.Fatal(err)
	}
	p := turnPairs(deltaLoad(t, s, "other-root"), 100)
	if err := s.Publish(t.Context(), scope, "other-child", p); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("UPDATE state_snapshots SET body=(SELECT body FROM state_snapshots WHERE response=?) WHERE response=?", s.responseKey(scope, "1"), s.responseKey(scope, "other-child")); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.Load(t.Context(), scope, "other-child"); ok || !errors.Is(err, ErrCorrupt) {
		t.Fatal(ok, err)
	}
}

func TestDeltaRejectsAuthenticatedDuplicateMarker(t *testing.T) {
	s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), keys(), nil)
	deltaTurns(t, s, 2)
	p := deltaLoad(t, s, "0")
	id, base := s.responseKey(scope, "1"), s.responseKey(scope, "0")
	if err := s.transaction(t.Context(), func(tx *sql.Tx) error {
		epoch, body, err := s.seal(t.Context(), tx, scope, id, p, base, 1)
		if err != nil {
			return err
		}
		_, err = tx.Exec("UPDATE state_snapshots SET epoch=?,body=? WHERE response=?", epoch, body, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.Load(t.Context(), scope, "1"); ok || !errors.Is(err, ErrCorrupt) {
		t.Fatal(ok, err)
	}
}
func TestDeltaExpiryAndRenew(t *testing.T) {
	now := time.Now()
	s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), keys(), func() time.Time { return now })
	deltaTurns(t, s, 4)
	p := deltaLoad(t, s, "3")
	now = now.Add(time.Hour)
	if err := s.Prune(t.Context()); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM state_snapshots").Scan(&n); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	refs, err := s.EpochReferences(t.Context())
	if err != nil || len(refs) != 0 {
		t.Fatal(refs, err)
	}
	if err = s.db.QueryRow("SELECT coalesce(sum(entries),0) FROM state_scopes").Scan(&n); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	if err = s.Renew(t.Context(), scope, "3", "completed", p); err != nil {
		t.Fatal(err)
	}
	base, d := nodeDepth(t, s, "3")
	if base.Valid || d != 0 {
		t.Fatal("renew delta")
	}
	assertPairs(t, deltaLoad(t, s, "3"), p)
}
func TestDeltaRotation(t *testing.T) {
	k := keys()
	s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), k, nil)
	s.opts.MaxDeltaDepth = 64
	deltaTurns(t, s, 50)
	before := deltaBytes(t, s)
	k.keys["two"] = bytes.Repeat([]byte{2}, 32)
	k.current = "two"
	if err := s.Rewrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	delete(k.keys, "one")
	if after := deltaBytes(t, s); after != before {
		t.Fatalf("rotation inflated bodies: %d -> %d", before, after)
	}
	if n := usage(t, s, "two"); n != 50 {
		t.Fatal(n)
	}
	for i := 0; i < 50; i++ {
		base, d := nodeDepth(t, s, fmt.Sprint(i))
		if d != i || base.Valid != (i > 0) {
			t.Fatal(i, d)
		}
		assertTurns(t, deltaLoad(t, s, fmt.Sprint(i)), i+1)
	}
	oldBudget := sealBudget
	sealBudget = 50
	defer func() { sealBudget = oldBudget }()
	if err := s.Publish(t.Context(), scope, "overflow", deltaLoad(t, s, "49")); !errors.Is(err, ErrRotationRequired) {
		t.Fatal(err)
	}
	if _, ok, err := s.Load(t.Context(), scope, "overflow"); ok || err != nil {
		t.Fatal(ok, err)
	}
}
func TestDeltaConcurrent(t *testing.T) {
	path := filepath.Join(privateTempDir(t), "state.db")
	s := openTest(t, path, keys(), nil)
	other := openTest(t, path, keys(), nil)
	deltaTurns(t, s, 3)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st := s
			if g%2 != 0 {
				st = other
			}
			for j := 0; j < 20; j++ {
				p := turnPairs(deltaLoad(t, st, "2"), 100+g*20+j)
				id := fmt.Sprintf("%d-%d", g, j)
				if err := st.Publish(t.Context(), scope, id, p); err != nil {
					t.Error(err)
					return
				}
				assertPairs(t, deltaLoad(t, st, id), p)
			}
		}()
	}
	wg.Wait()
}

// Physical row order and SQLite's unordered scan direction must not determine
// the order in which authenticated ancestors are materialized.
func TestDeltaReverseInsertion(t *testing.T) {
	s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), keys(), nil)
	deltaTurns(t, s, 20)
	tx, err := s.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, query := range []string{
		"CREATE TEMP TABLE reversed AS SELECT * FROM state_snapshots",
		"DELETE FROM state_snapshots",
		"INSERT INTO state_snapshots SELECT * FROM reversed ORDER BY depth DESC",
		"DROP TABLE reversed",
	} {
		if _, err := tx.ExecContext(t.Context(), query); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var firstDepth int
	if err := s.db.QueryRow("SELECT depth FROM state_snapshots ORDER BY rowid LIMIT 1").Scan(&firstDepth); err != nil {
		t.Fatal(err)
	}
	if firstDepth != 19 {
		t.Fatalf("first physical node depth = %d", firstDepth)
	}
	s.readDB.SetMaxOpenConns(1)
	for _, direction := range []string{"ON", "OFF"} {
		if _, err := s.readDB.Exec("PRAGMA reverse_unordered_selects=" + direction); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 20; i++ {
			assertTurns(t, deltaLoad(t, s, fmt.Sprint(i)), i+1)
		}
	}
}

func TestDeltaConcurrentContinuations(t *testing.T) {
	path := filepath.Join(privateTempDir(t), "state.db")
	stores := []*Store{openTest(t, path, keys(), nil), openTest(t, path, keys(), nil)}
	deltaTurns(t, stores[0], 1)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for writer, st := range stores {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			previous := "0"
			for step := 0; step < 40; step++ {
				p := turnPairs(deltaLoad(t, st, previous), 100+writer*40+step)
				id := fmt.Sprintf("writer-%d-%d", writer, step)
				if err := st.Publish(t.Context(), scope, id, p); err != nil {
					t.Error(err)
					return
				}
				// Read through the other connection pool while both branches advance.
				assertPairs(t, deltaLoad(t, stores[1-writer], id), p)
				previous = id
			}
		}()
	}
	close(start)
	wg.Wait()
	var chains, nodes int
	if err := stores[0].db.QueryRow("SELECT count(DISTINCT chain), count(*) FROM state_snapshots").Scan(&chains, &nodes); err != nil {
		t.Fatal(err)
	}
	if chains != 1 || nodes != 81 {
		t.Fatalf("chains=%d nodes=%d", chains, nodes)
	}
	for writer := range stores {
		p := deltaLoad(t, stores[0], "0")
		for step := 0; step < 40; step++ {
			p = turnPairs(p, 100+writer*40+step)
			assertPairs(t, deltaLoad(t, stores[1], fmt.Sprintf("writer-%d-%d", writer, step)), p)
		}
	}
}

func TestSchemaV3Migrates(t *testing.T) {
	path := filepath.Join(privateTempDir(t), "state.db")
	data, err := os.ReadFile("testdata/state-v3.db")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open(sqlitefile.Driver, path)
	if err != nil {
		t.Fatal(err)
	}
	var before []byte
	if err = raw.QueryRow("SELECT body FROM state_snapshots").Scan(&before); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := openTest(t, path, keys(), nil)
			p := deltaLoad(t, s, "old")
			assertPairs(t, p, snapshot())
		}()
	}
	wg.Wait()
	s := openTest(t, path, keys(), nil)
	var v, u, e int
	plan, err := s.db.Query("EXPLAIN QUERY PLAN "+materializeSQL, s.scopeKey(scope), s.responseKey(scope, "old"), s.opts.MaxSnapshotBytes+28, maxNodeDepth)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Close()
	for plan.Next() {
		var id, parent, unused int
		var detail string
		if err = plan.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		t.Log(detail)
	}
	if err = plan.Err(); err != nil {
		t.Fatal(err)
	}
	plan.Close()
	if err = s.db.QueryRow("SELECT version FROM state_meta").Scan(&v); err != nil {
		t.Fatal(err)
	}
	if err = s.db.QueryRow("PRAGMA user_version").Scan(&u); err != nil {
		t.Fatal(err)
	}
	if err = s.db.QueryRow("SELECT version FROM state_snapshots").Scan(&e); err != nil {
		t.Fatal(err)
	}
	if v != 4 || u != 4 || e != 2 {
		t.Fatal(v, u, e)
	}
	var after []byte
	if err = s.db.QueryRow("SELECT body FROM state_snapshots").Scan(&after); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("migration rewrote legacy ciphertext")
	}
	baseOld, depthOld := nodeDepth(t, s, "old")
	if baseOld.Valid || depthOld != 0 {
		t.Fatal("legacy node not standalone")
	}
	p := deltaLoad(t, s, "old")
	if err = s.Publish(t.Context(), scope, "next", turnPairs(p, 1)); err != nil {
		t.Fatal(err)
	}
	base, d := nodeDepth(t, s, "next")
	if !base.Valid || base.String != s.responseKey(scope, "old") || d != 1 {
		t.Fatal(base, d)
	}
	k := s.opts.Keys.(*testKeys)
	k.current = "two"
	k.keys["two"] = bytes.Repeat([]byte{2}, 32)
	if err = s.Rewrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	delete(k.keys, "one")
	assertPairs(t, deltaLoad(t, s, "old"), p)
	assertPairs(t, deltaLoad(t, s, "next"), turnPairs(p, 1))
	if err = s.db.QueryRow("SELECT min(version) FROM state_snapshots").Scan(&e); err != nil || e != 3 {
		t.Fatal(e, err)
	}
	if _, err = s.db.Exec("UPDATE state_meta SET version=5"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err = Open(Options{Path: path, TTL: time.Hour, Keys: keys(), IndexKeys: keys()}); !errors.Is(err, ErrVersion) {
		t.Fatal(err)
	}
}

func deltaLoad(t *testing.T, s *Store, id string) engine.StateSnapshot {
	t.Helper()
	p, ok, err := s.Load(t.Context(), scope, id)
	if err != nil || !ok {
		t.Fatalf("Load(%s): %v %v", id, ok, err)
	}
	return p
}
func deltaTurns(t *testing.T, s *Store, n int) {
	t.Helper()
	p := engine.StateSnapshot{}
	for i := 0; i < n; i++ {
		if i > 0 {
			p = deltaLoad(t, s, fmt.Sprint(i-1))
		}
		if err := s.Publish(t.Context(), scope, fmt.Sprint(i), turnPairs(p, i)); err != nil {
			t.Fatal(err)
		}
	}
}
func deltaBytes(t *testing.T, s *Store) int64 {
	t.Helper()
	var n int64
	if err := s.db.QueryRow("SELECT sum(length(body)) FROM state_snapshots").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
func TestDeltaLinearGrowth(t *testing.T) {
	var sizes []int64
	for _, n := range []int{100, 200} {
		s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), keys(), nil)
		s.opts.MaxDeltaDepth = 1024
		deltaTurns(t, s, n)
		sizes = append(sizes, deltaBytes(t, s))
	}
	if float64(sizes[1])/float64(sizes[0]) >= 2.5 {
		t.Fatalf("nonlinear body growth: %v", sizes)
	}
}

func TestThousandTurnsLinear(t *testing.T) {
	if testing.Short() {
		t.Skip("1000 turn regression")
	}
	s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), keys(), nil)
	s.opts.MaxDeltaDepth = 1024
	deltaTurns(t, s, 1000)
	if n := deltaBytes(t, s); n >= 2<<20 {
		t.Fatalf("body bytes: %d", n)
	}
	var depth int
	if err := s.db.QueryRow("SELECT max(depth) FROM state_snapshots").Scan(&depth); err != nil || depth != 999 {
		t.Fatalf("depth=%d: %v", depth, err)
	}
	for _, i := range []int{1, 100, 500, 999} {
		assertTurns(t, deltaLoad(t, s, fmt.Sprint(i)), i+1)
	}
	for j := 0; j < 2; j++ {
		p := turnPairs(deltaLoad(t, s, "100"), 1000+j)
		id := fmt.Sprintf("branch-%d", j)
		if err := s.Publish(t.Context(), scope, id, p); err != nil {
			t.Fatal(err)
		}
		assertPairs(t, deltaLoad(t, s, id), p)
		if err := s.db.QueryRow("SELECT depth FROM state_snapshots WHERE response=?", s.responseKey(scope, id)).Scan(&depth); err != nil || depth != 101 {
			t.Fatalf("branch depth=%d: %v", depth, err)
		}
	}
	assertTurns(t, deltaLoad(t, s, "999"), 1000)
}
func assertPairs(t *testing.T, got, want engine.StateSnapshot) {
	t.Helper()
	m := map[string]engine.ReplacementPair{}
	for _, p := range want.Pairs {
		m[p.Marker] = p
	}
	if len(got.Pairs) != len(m) {
		t.Fatalf("pairs=%d want=%d", len(got.Pairs), len(m))
	}
	for _, p := range got.Pairs {
		if q, ok := m[p.Marker]; !ok || p != q {
			t.Fatal("pair mismatch")
		}
		delete(m, p.Marker)
	}
}
func assertTurns(t *testing.T, p engine.StateSnapshot, n int) {
	t.Helper()
	want := engine.StateSnapshot{}
	for i := 0; i < n; i++ {
		want.Pairs = append(want.Pairs, turnPairs(engine.StateSnapshot{}, i).Pairs...)
	}
	assertPairs(t, p, want)
}
