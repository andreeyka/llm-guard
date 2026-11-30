package journal

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRewrapReadsActiveEpochInCandidateSnapshot(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "journal")
	s, err := Open(dir, time.Hour, time.Now)
	must(t, err)
	defer s.Close()
	other, err := Open(dir, time.Hour, time.Now)
	must(t, err)
	defer other.Close()
	_, err = s.db.Exec("UPDATE epoch_usage SET seals=?", SealBudget)
	must(t, err)
	var rotated string
	testHookBeforeRewrapSnapshot = func() {
		must(t, other.Put(ctx, Record{ID: "new"}))
		rotated, err = other.ActiveEpoch(ctx)
		must(t, err)
		if rotated == "1" {
			t.Fatal("writer did not rotate")
		}
	}
	defer func() { testHookBeforeRewrapSnapshot = nil }()
	must(t, s.Rewrap(ctx))
	if used := epochUsage(t, s, rotated); used != 5 {
		t.Fatalf("new epoch spent %d nonce, want only the writer's 5", used)
	}
}

func TestRewrapSkipsReservedEpochCells(t *testing.T) {
	s, keys, _ := encryptedFixture(t)
	ctx := context.Background()
	must(t, s.Put(ctx, Record{ID: "old", Path: "kept"}))
	_, err := s.db.Exec("UPDATE epoch_heads SET active='two' WHERE base='one'")
	must(t, err)
	var before []byte
	must(t, s.db.QueryRow("SELECT data FROM secrets WHERE owner='old' AND kind='path'").Scan(&before))
	hook := &lookupHookKeys{KeyProvider: keys}
	s.keys = hook
	called := false
	hook.hook = func(epoch string) {
		if epoch != "one" || called {
			return
		}
		called = true
		// Another process switches the head after the candidate snapshot.
		_, err := s.db.Exec("UPDATE epoch_heads SET active='one' WHERE base='one'")
		must(t, err)
	}
	must(t, s.Rewrap(ctx))
	if !called {
		t.Fatal("candidate lookup hook was not reached")
	}
	var after []byte
	must(t, s.db.QueryRow("SELECT data FROM secrets WHERE owner='old' AND kind='path'").Scan(&after))
	if !bytes.Equal(before, after) {
		t.Fatal("rewrapped a cell into its existing epoch")
	}
}

func analyticsRecord(s *Store, n int) Record {
	r := Record{ID: "analytics"}
	for i := 0; i < n; i++ {
		r.Hits = append(r.Hits, Hit{ID: fmt.Sprint(i), RuleID: "rule", Direction: "request", Path: "/input", Original: "example", Value: s.Fingerprint("example")})
	}
	return r
}

func TestAnalyticsDoesNotBlockDurableWrites(t *testing.T) {
	s, _, _ := encryptedFixture(t)
	must(t, s.Put(context.Background(), analyticsRecord(s, 5000)))
	tx, err := s.readDB.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	must(t, err)
	defer tx.Rollback()
	var n int
	must(t, tx.QueryRow("SELECT count(*) FROM hits").Scan(&n))
	if n != 5000 {
		t.Fatal(n)
	}
	w := NewWriter(s, true, true)
	defer w.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for i := 0; i < 20; i++ {
		must(t, w.RecordDurable(ctx, Record{ID: fmt.Sprint(i)}))
	}
}

func TestRuleAnalyticsLooksUpKeyOncePerEpoch(t *testing.T) {
	s, k, _ := encryptedFixture(t)
	must(t, s.Put(context.Background(), analyticsRecord(s, 300)))
	k.reads = 0
	a, err := s.RuleAnalytics(WithOriginals(context.Background()), "rule", 10)
	must(t, err)
	if a.Total != 300 || len(a.Paths) != 1 || len(a.Top) != 1 || a.Top[0].Example != "example" {
		t.Fatalf("%+v", a)
	}
	if k.reads > 2 {
		t.Fatalf("Lookup called %d times for one epoch", k.reads)
	}
}

func TestRuleAnalyticsSnapshotDuringPrune(t *testing.T) {
	s, _, _ := encryptedFixture(t)
	must(t, s.Put(context.Background(), analyticsRecord(s, 3)))
	testHookAfterTop = func() {
		s.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
		must(t, s.Prune(context.Background()))
	}
	defer func() { testHookAfterTop = nil }()
	a, err := s.RuleAnalytics(WithOriginals(context.Background()), "rule", 10)
	must(t, err)
	if a.Total != 3 || len(a.Top) != 1 || a.Top[0].Example != "example" {
		t.Fatalf("%+v", a)
	}
}

func epochUsage(t *testing.T, s *Store, epoch string) int64 {
	t.Helper()
	var n int64
	must(t, s.db.QueryRow("SELECT COALESCE((SELECT seals FROM epoch_usage WHERE epoch=?),0)", epoch).Scan(&n))
	return n
}

func TestRewrapUnreadableCellSpendsNoBudget(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "journal")
	s, err := Open(dir, time.Hour, time.Now)
	must(t, err)
	must(t, s.Put(context.Background(), Record{ID: "old"}))
	must(t, s.Close())
	keys := FileKeys{Dir: DefaultKeyDir(dir), Epoch: "2"}
	s, err = Open(dir, time.Hour, time.Now, keys)
	must(t, err)
	defer s.Close()
	oldKeyPath := filepath.Join(keys.Dir, "journal-1.key")
	oldKey, err := os.ReadFile(oldKeyPath)
	must(t, err)
	must(t, os.Remove(oldKeyPath))
	before := epochUsage(t, s, "2")
	for i := 0; i < 20; i++ {
		_ = s.Rewrap(context.Background())
		if n := epochUsage(t, s, "2"); n != before {
			t.Errorf("tick %d spent %d nonce", i, n-before)
		}
		if s.MaintenanceError() == "" {
			t.Errorf("tick %d cleared maintenance error", i)
		}
	}
	files, err := filepath.Glob(filepath.Join(keys.Dir, "journal-auto-*.key"))
	must(t, err)
	if len(files) != 0 {
		t.Fatal(files)
	}
	must(t, os.WriteFile(oldKeyPath, oldKey, 0600))
	must(t, s.Rewrap(context.Background()))
	if s.MaintenanceError() == "" {
		t.Fatal("cleared error before finishing the clean pass")
	}
	must(t, s.Rewrap(context.Background()))
	if s.MaintenanceError() != "" {
		t.Fatal("clean pass did not clear maintenance error")
	}
}

func TestRewrapReservesExactCount(t *testing.T) {
	s, k, _ := encryptedFixture(t)
	must(t, s.Put(context.Background(), Record{ID: "old"}))
	_, err := s.db.Exec("UPDATE secrets SET data=x'00' WHERE kind IN ('path','original_request')")
	must(t, err)
	k.current = "two"
	before, err := s.EpochReferences(context.Background())
	must(t, err)
	err = s.Rewrap(context.Background())
	if !errors.Is(err, ErrCorrupt) {
		t.Fatal(err)
	}
	after, err := s.EpochReferences(context.Background())
	must(t, err)
	if after["one"] != 2 || before["one"]-after["one"] != 3 {
		t.Fatal(before, after)
	}
	if n := epochUsage(t, s, "two"); n != 3 {
		t.Fatalf("reserved %d, rewrapped 3", n)
	}
}

func TestRewrapNearBudgetWithoutOldCellsIsNoop(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "journal")
	s, err := Open(dir, time.Hour, time.Now)
	must(t, err)
	defer s.Close()
	must(t, s.Put(context.Background(), Record{ID: "old"}))
	_, err = s.db.Exec("UPDATE epoch_usage SET seals=?", SealBudget-10)
	must(t, err)
	before, err := s.ActiveEpoch(context.Background())
	must(t, err)
	must(t, s.Rewrap(context.Background()))
	after, err := s.ActiveEpoch(context.Background())
	must(t, err)
	if before != after {
		t.Fatalf("no-op rotated %s to %s", before, after)
	}
	files, err := filepath.Glob(filepath.Join(DefaultKeyDir(dir), "journal-auto-*.key"))
	must(t, err)
	if len(files) != 0 {
		t.Fatal(files)
	}
}

func TestRewrapWaitsForConcurrentWriter(t *testing.T) {
	s, k, dir := encryptedFixture(t)
	must(t, s.Put(context.Background(), Record{ID: "old"}))
	k.current = "two"
	other, err := Open(dir, time.Hour, time.Now, k)
	must(t, err)
	defer other.Close()
	tx, err := other.db.Begin()
	must(t, err)
	defer tx.Rollback()
	_, err = tx.Exec("UPDATE epoch_usage SET seals=seals")
	must(t, err)
	done := make(chan error, 1)
	go func() { done <- s.Rewrap(context.Background()) }()
	select {
	case err := <-done:
		t.Fatalf("rewrap did not wait: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	must(t, tx.Commit())
	select {
	case err := <-done:
		must(t, err)
	case <-time.After(6 * time.Second):
		t.Fatal("rewrap did not resume")
	}
}

type lookupHookKeys struct {
	KeyProvider
	hook func(string)
}

func (k *lookupHookKeys) Lookup(ctx context.Context, epoch string) (Key, error) {
	if k.hook != nil {
		k.hook(epoch)
	}
	return k.KeyProvider.Lookup(ctx, epoch)
}

// A write committed after the candidate snapshot must neither cause a deferred
// transaction upgrade failure nor be overwritten by stale maintenance data.
func TestRewrapPreservesConcurrentReplacement(t *testing.T) {
	s, keys, dir := encryptedFixture(t)
	ctx := context.Background()
	must(t, s.Put(ctx, Record{ID: "f", Revision: "r", Path: "old", RuleYAML: map[string]string{"rule": "old yaml"}}))
	keys.current = "two"
	// A writer still on the old epoch also requires the ciphertext comparison.
	other, err := Open(dir, time.Hour, time.Now, testRing())
	must(t, err)
	defer other.Close()
	hook := &lookupHookKeys{KeyProvider: keys}
	s.keys = hook
	called := false
	hook.hook = func(epoch string) {
		if epoch != "one" || called {
			return
		}
		called = true
		writeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		must(t, other.Put(writeCtx, Record{ID: "f", Revision: "r", Path: "new"}))
		k, err := other.reserveKey(writeCtx, 1)
		must(t, err)
		data, err := seal(k, versionID("rule", "r"), "rule_yaml", []byte("new yaml"))
		must(t, err)
		_, err = other.db.ExecContext(writeCtx, "UPDATE versions SET epoch=?,yaml=? WHERE rule_id='rule' AND revision='r'", k.ID, data)
		must(t, err)
	}
	must(t, s.Rewrap(ctx))
	if !called {
		t.Fatal("did not exercise candidate snapshot")
	}
	r, err := s.Flow(WithOriginals(ctx), "f")
	must(t, err)
	if r.Path != "new" {
		t.Fatalf("overwrote concurrent replacement: %q", r.Path)
	}
	yaml, err := s.RuleVersion(WithOriginals(ctx), "rule", "r")
	must(t, err)
	if yaml != "new yaml" {
		t.Fatalf("overwrote concurrent version: %q", yaml)
	}
}

func TestRevealCachesKeysForOneCall(t *testing.T) {
	s, k, _ := encryptedFixture(t)
	ctx := WithOriginals(context.Background())
	must(t, s.Put(ctx, analyticsRecord(s, 20)))
	for _, read := range []struct {
		name string
		run  func() error
	}{
		{"Flow", func() error {
			r, e := s.Flow(ctx, "analytics")
			if e == nil && (len(r.Hits) != 20 || r.Hits[0].Original != "example") {
				t.Fatal(r)
			}
			return e
		}},
		{"Hits", func() error {
			p, e := s.Hits(ctx, "rule", 20, "")
			if e == nil && (len(p.Items) != 20 || p.Items[0].Original != "example") {
				t.Fatal(p)
			}
			return e
		}},
	} {
		t.Run(read.name, func(t *testing.T) {
			for i := 0; i < 2; i++ {
				k.reads = 0
				must(t, read.run())
				if k.reads != 1 {
					t.Fatalf("Lookup called %d times", k.reads)
				}
			}
		})
	}
}

func TestRuleAnalyticsRejectsMissingPath(t *testing.T) {
	s, _, _ := encryptedFixture(t)
	must(t, s.Put(context.Background(), analyticsRecord(s, 1)))
	_, err := s.db.Exec("DELETE FROM secrets WHERE owner=? AND kind=?", "analytics", hitKind("0", "path"))
	must(t, err)
	_, err = s.RuleAnalytics(WithOriginals(context.Background()), "rule", 10)
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("missing path: %v", err)
	}
}
