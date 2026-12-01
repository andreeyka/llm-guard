package journal

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDefaultReadsAreFailClosed(t *testing.T) {
	s, k, _ := encryptedFixture(t)
	ctx := context.Background()
	must(t, s.Put(ctx, Record{ID: "f", Path: "secret", Revision: "r", RuleYAML: map[string]string{"r": "secret"}, OriginalRequest: Body{Text: "secret", Available: true}, SentRequest: Body{Text: "secret", Available: true}, ReceivedResponse: Body{Text: "secret", Available: true}, ClientResponse: Body{Text: "secret", Available: true}, Hits: []Hit{{ID: "h", RuleID: "r", Original: "secret", Path: "secret", Direction: "request", Value: "hash"}}}))
	k.mu.Lock()
	k.unavailable = true
	before := k.reads
	k.mu.Unlock()
	flow, e := s.Flow(ctx, "f")
	must(t, e)
	if flow.Path != "" || flow.OriginalRequest.Text != "" || flow.SentRequest.Text != "" || flow.ReceivedResponse.Text != "" || flow.ClientResponse.Text != "" || flow.Hits[0].Original != "" || flow.Hits[0].Path != "" {
		t.Fatal("default Flow disclosed originals")
	}
	hits, e := s.Hits(ctx, "r", 10, "")
	must(t, e)
	if hits.Items[0].Original != "" || hits.Items[0].Path != "" {
		t.Fatal(hits)
	}
	flows, e := s.Flows(ctx, FlowQuery{})
	must(t, e)
	if flows.Items[0].Path != "" {
		t.Fatal(flows)
	}
	a, e := s.RuleAnalytics(ctx, "r", 10)
	must(t, e)
	if len(a.Paths) != 0 || a.Top[0].Example != "" {
		t.Fatal(a)
	}
	if _, e = s.RuleVersion(ctx, "r", "r"); !errors.Is(e, ErrRevealRequired) {
		t.Fatal(e)
	}
	_, e = s.Flow(WithoutOriginals(WithOriginals(ctx)), "f")
	must(t, e)
	k.mu.Lock()
	after := k.reads
	k.mu.Unlock()
	if after != before {
		t.Fatal("default reader requested a key")
	}
	if _, e = s.Flow(WithOriginals(ctx), "f"); !errors.Is(e, ErrKeyUnavailable) {
		t.Fatal(e)
	}
}

func TestKeysMustBeOutsideJournal(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "journal")
	for _, keyDir := range []string{dir, filepath.Join(dir, "keys"), filepath.Join(dir, "a", "..", "keys")} {
		if s, e := Open(dir, time.Hour, time.Now, FileKeys{Dir: keyDir, Epoch: "1"}); e == nil {
			s.Close()
			t.Fatal("accepted nested keys", keyDir)
		}
	}
	must(t, os.Symlink(dir, filepath.Join(root, "alias")))
	if s, e := Open(dir, time.Hour, time.Now, FileKeys{Dir: filepath.Join(root, "alias", "nested"), Epoch: "1"}); e == nil {
		s.Close()
		t.Fatal("symlink bypass")
	}
	s, e := Open(dir, time.Hour, time.Now)
	must(t, e)
	must(t, s.Close())
	entries, e := os.ReadDir(dir)
	must(t, e)
	for _, entry := range entries {
		if strings.Contains(entry.Name(), "key") {
			t.Fatal("keys inside journal")
		}
	}
	kd := DefaultKeyDir(dir)
	st, e := os.Stat(kd)
	must(t, e)
	if st.Mode().Perm() != 0700 {
		t.Fatal(st.Mode())
	}
	st, e = os.Stat(filepath.Join(kd, "journal-1.key"))
	must(t, e)
	if st.Mode().Perm() != 0600 {
		t.Fatal(st.Mode())
	}
	must(t, os.Chmod(kd, 0755))
	if s, e = Open(dir, time.Hour, time.Now); e == nil {
		s.Close()
		t.Fatal("wide key dir accepted")
	}
}

func TestMoveExistingKeysWithoutRegeneration(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "journal")
	s, e := Open(dir, time.Hour, time.Now)
	must(t, e)
	must(t, s.Put(context.Background(), Record{ID: "f", OriginalRequest: Body{Text: "kept"}}))
	must(t, s.Close())
	keys := DefaultKeyDir(dir)
	legacy := filepath.Join(dir, "keys")
	must(t, os.Rename(keys, legacy))
	if s, e = Open(dir, time.Hour, time.Now); e == nil {
		s.Close()
		t.Fatal("legacy keys silently accepted")
	}
	if _, e = os.Stat(keys); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("keys regenerated")
	}
	must(t, os.Rename(legacy, keys))
	s, e = Open(dir, time.Hour, time.Now)
	must(t, e)
	defer s.Close()
	r, e := s.Flow(WithOriginals(context.Background()), "f")
	must(t, e)
	if r.OriginalRequest.Text != "kept" {
		t.Fatal(r)
	}
}

func TestAutomaticNonceBudgetAndRestart(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "journal")
	s, e := Open(dir, time.Hour, time.Now)
	must(t, e)
	must(t, s.Put(ctx, Record{ID: "old", OriginalRequest: Body{Text: "old"}}))
	_, e = s.db.Exec("UPDATE epoch_usage SET seals=? WHERE epoch='1'", SealBudget-4)
	must(t, e)
	must(t, s.Put(ctx, Record{ID: "new", OriginalRequest: Body{Text: "new"}}))
	active, e := s.ActiveEpoch(ctx)
	must(t, e)
	if active == "1" {
		t.Fatal("did not rotate")
	}
	var usage int64
	must(t, s.db.QueryRow("SELECT seals FROM epoch_usage WHERE epoch=?", active).Scan(&usage))
	if usage != 5 {
		t.Fatal(usage)
	}
	// Failed data transaction still consumes all reserved nonces.
	if e = s.Put(ctx, Record{ID: "bad", Hits: []Hit{{ID: "duplicate"}, {ID: "duplicate"}}}); e == nil {
		t.Fatal("duplicate accepted")
	}
	must(t, s.db.QueryRow("SELECT seals FROM epoch_usage WHERE epoch=?", active).Scan(&usage))
	if usage != 14 {
		t.Fatal("rollback refunded budget", usage)
	}
	must(t, s.Rewrap(ctx))
	refs, e := s.EpochReferences(ctx)
	must(t, e)
	if refs["1"] != 0 {
		t.Fatal(refs)
	}
	must(t, s.Close())
	must(t, os.Remove(filepath.Join(DefaultKeyDir(dir), "journal-1.key")))
	s, e = Open(dir, time.Hour, time.Now)
	must(t, e)
	defer s.Close()
	current, e := s.ActiveEpoch(ctx)
	must(t, e)
	if current != active {
		t.Fatal("lost automatic epoch")
	}
	r, e := s.Flow(WithOriginals(ctx), "old")
	must(t, e)
	if r.OriginalRequest.Text != "old" {
		t.Fatal(r)
	}
	var syncMode, tempMode int
	must(t, s.db.QueryRow("PRAGMA synchronous").Scan(&syncMode))
	must(t, s.db.QueryRow("PRAGMA temp_store").Scan(&tempMode))
	if syncMode != 2 || tempMode != 2 {
		t.Fatalf("sync=%d temp=%d", syncMode, tempMode)
	}
}

func TestConcurrentBudgetReservationsAcrossStores(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "journal")
	a, e := Open(dir, time.Hour, time.Now)
	must(t, e)
	defer a.Close()
	must(t, a.Put(ctx, Record{ID: "seed"}))
	b, e := Open(dir, time.Hour, time.Now)
	must(t, e)
	defer b.Close()
	_, e = a.db.Exec("UPDATE epoch_usage SET seals=? WHERE epoch='1'", SealBudget-10)
	must(t, e)
	var wg sync.WaitGroup
	for n, s := range []*Store{a, b} {
		wg.Go(func() {
			for i := 0; i < 5; i++ {
				if e := s.Put(ctx, Record{ID: strings.Repeat("x", n+1) + string(rune('a'+i))}); e != nil {
					t.Error(e)
				}
			}
		})
	}
	wg.Wait()
	var sum int64
	must(t, a.db.QueryRow("SELECT sum(seals) FROM epoch_usage").Scan(&sum))
	if sum != SealBudget-10+50 {
		t.Fatal("lost nonce reservations", sum)
	}
	var over int
	must(t, a.db.QueryRow("SELECT count(*) FROM epoch_usage WHERE seals>?", SealBudget).Scan(&over))
	if over != 0 {
		t.Fatal("budget exceeded")
	}
}

func TestExternalProviderExhaustionFailsClosed(t *testing.T) {
	s, _, _ := encryptedFixture(t)
	ctx := context.Background()
	must(t, s.Put(ctx, Record{ID: "seed"}))
	_, e := s.db.Exec("UPDATE epoch_usage SET seals=?", SealBudget)
	must(t, e)
	if e = s.Put(ctx, Record{ID: "bad"}); !errors.Is(e, ErrRotationRequired) {
		t.Fatal(e)
	}
}

func TestLegacySchema3ForcesFreshEpoch(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "journal")
	s, e := Open(dir, time.Hour, time.Now)
	must(t, e)
	must(t, s.Put(ctx, Record{ID: "old", OriginalRequest: Body{Text: "kept"}}))
	_, e = s.db.Exec("DROP TABLE epoch_usage; DROP TABLE epoch_heads; DELETE FROM meta WHERE key IN ('fingerprint_key_check','fingerprint_checkpoint_done'); INSERT INTO meta VALUES('value_salt',?); PRAGMA user_version=3", s.salt)
	must(t, e)
	must(t, s.Close())
	s, e = Open(dir, time.Hour, time.Now)
	must(t, e)
	defer s.Close()
	must(t, s.Rewrap(ctx))
	// Rewrap without old cells is a no-op, even for an exhausted epoch.
	// The first new write must rotate before using the unknown lifetime key.
	must(t, s.Put(ctx, Record{ID: "new"}))
	var cells, oldEpochCells int
	must(t, s.db.QueryRow("SELECT count(*),COALESCE(SUM(epoch='1'),0) FROM secrets WHERE owner='new'").Scan(&cells, &oldEpochCells))
	if cells != 5 || oldEpochCells != 0 {
		t.Fatalf("new record has %d cells, %d encrypted with the exhausted epoch", cells, oldEpochCells)
	}
	must(t, s.Rewrap(ctx))
	var layout int
	must(t, s.db.QueryRow("PRAGMA user_version").Scan(&layout))
	if layout != schemaVersion {
		t.Fatal("old binaries could bypass nonce budget", layout)
	}
	active, e := s.ActiveEpoch(ctx)
	must(t, e)
	if active == "1" {
		t.Fatal("trusted unknown lifetime counter")
	}
	r, e := s.Flow(WithOriginals(ctx), "old")
	must(t, e)
	if r.OriginalRequest.Text != "kept" {
		t.Fatal(r)
	}
}

func TestMaintenanceErrorLoggedImmediately(t *testing.T) {
	s, k, _ := encryptedFixture(t)
	ctx := context.Background()
	must(t, s.Put(ctx, Record{ID: "f"}))
	k.mu.Lock()
	k.current = "two"
	delete(k.keys, "one")
	k.mu.Unlock()
	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(old)
	if e := s.Rewrap(ctx); !errors.Is(e, ErrKeyUnavailable) {
		t.Fatal(e)
	}
	if s.MaintenanceError() != "key_unavailable" || !strings.Contains(log.String(), "journal maintenance failed") {
		t.Fatalf("status=%q log=%s", s.MaintenanceError(), log.String())
	}
}

func TestTemporaryStorageOnReplacementConnections(t *testing.T) {
	s, _, _ := encryptedFixture(t)
	for _, db := range []*sql.DB{s.db, s.readDB} {
		db.SetMaxIdleConns(0)
		for i := 0; i < 3; i++ {
			var mode int
			must(t, db.QueryRow("PRAGMA temp_store").Scan(&mode))
			if mode != 2 {
				t.Fatal("temporary storage can spill outside journal", mode)
			}
			if db == s.readDB {
				must(t, db.QueryRow("PRAGMA query_only").Scan(&mode))
				if mode != 1 {
					t.Fatal("reader permits writes")
				}
			}
		}
	}
}

func TestExistingKeyNotRebudgetedForNewDatabase(t *testing.T) {
	root := t.TempDir()
	keys := FileKeys{Dir: filepath.Join(root, "keys"), Epoch: "1"}
	a, e := Open(filepath.Join(root, "a"), time.Hour, time.Now, keys)
	must(t, e)
	must(t, a.Put(context.Background(), Record{ID: "a"}))
	must(t, a.Close())
	b, e := Open(filepath.Join(root, "b"), time.Hour, time.Now, keys)
	must(t, e)
	defer b.Close()
	must(t, b.Put(context.Background(), Record{ID: "b"}))
	active, e := b.ActiveEpoch(context.Background())
	must(t, e)
	if active == "1" {
		t.Fatal("reused epoch with an unknown lifetime count")
	}
}
