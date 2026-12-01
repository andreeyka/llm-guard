package store

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
)

func smallSealBudget(t *testing.T, n int64) {
	t.Helper()
	old := sealBudget
	sealBudget = n
	t.Cleanup(func() { sealBudget = old })
}

func usage(t *testing.T, s *Store, epoch string) int64 {
	t.Helper()
	var n int64
	if err := s.db.QueryRow("SELECT COALESCE((SELECT seals FROM state_epoch_usage WHERE epoch=?),0)", epoch).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestSealBudgetRequiresRotation(t *testing.T) {
	smallSealBudget(t, 3)
	k := keys()
	s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), k, nil)
	p := snapshot()
	p.ChainID = "old-chain"
	for i := range 3 {
		if err := s.Publish(t.Context(), scope, fmt.Sprint(i), p); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Publish(t.Context(), scope, "fourth", p); !errors.Is(err, ErrRotationRequired) {
		t.Fatalf("fourth Publish = %v, want rotation required", err)
	}
	if _, ok, err := s.Load(t.Context(), scope, "fourth"); err != nil || ok {
		t.Fatalf("rejected snapshot persisted: %v %v", ok, err)
	}
	if got := usage(t, s, "one"); got != 3 {
		t.Fatalf("usage = %d", got)
	}
	// Identical replay in the current epoch does not encrypt again.
	if err := s.Publish(t.Context(), scope, "0", p); err != nil {
		t.Fatal(err)
	}
	k.current = "two"
	k.keys["two"] = bytes.Repeat([]byte{2}, 32)
	if err := s.Publish(t.Context(), scope, "new", snapshot()); err != nil {
		t.Fatal(err)
	}
	// Three old snapshots cannot fit in the two remaining slots. The entire
	// chain and its partial usage must roll back together.
	if err := s.Rewrap(t.Context()); !errors.Is(err, ErrRotationRequired) {
		t.Fatalf("Rewrap = %v", err)
	}
	if got := usage(t, s, "two"); got != 1 {
		t.Fatalf("rolled back usage = %d", got)
	}
	sealBudget = 4
	if err := s.Rewrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	refs, err := s.EpochReferences(t.Context())
	if err != nil || refs["one"] != 0 || usage(t, s, "two") != 4 {
		t.Fatalf("rotation refs = %v, err = %v", refs, err)
	}
	for i := range 3 {
		if got, ok, err := s.Load(t.Context(), scope, fmt.Sprint(i)); err != nil || !ok || got.Pairs[0] != p.Pairs[0] {
			t.Fatalf("rotated snapshot: %v %v", ok, err)
		}
	}
}

func TestEpochUsageSurvivesRestart(t *testing.T) {
	smallSealBudget(t, 1)
	path := filepath.Join(privateTempDir(t), "state.db")
	k := keys()
	s := openTest(t, path, k, nil)
	if err := s.Publish(t.Context(), scope, "first", snapshot()); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTest(t, path, k, nil)
	if err := s.Publish(t.Context(), scope, "second", snapshot()); !errors.Is(err, ErrRotationRequired) {
		t.Fatalf("Publish after restart = %v", err)
	}
	if got := usage(t, s, "one"); got != 1 {
		t.Fatalf("usage after restart = %d", got)
	}
}

func TestSchemaV2Migrates(t *testing.T) {
	path := filepath.Join(privateTempDir(t), "state.db")
	k := keys()
	s := openTest(t, path, k, nil)
	if err := s.Publish(t.Context(), scope, "old", snapshot()); err != nil {
		t.Fatal(err)
	}
	// Recreate the v2 database layout. Snapshot envelopes remain unchanged across
	// this schema-only migration; assert that explicitly below.
	if _, err := s.db.Exec("ALTER TABLE state_snapshots DROP COLUMN base; ALTER TABLE state_snapshots DROP COLUMN depth; DROP TABLE IF EXISTS state_epoch_usage; UPDATE state_meta SET version=2; PRAGMA user_version=0"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTest(t, path, k, nil)
	var version, envelope, pragma int
	if err := s.db.QueryRow("SELECT version FROM state_meta").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow("SELECT version FROM state_snapshots").Scan(&envelope); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&pragma); err != nil {
		t.Fatal(err)
	}
	if version != 4 || pragma != 4 || envelope != snapshotVersion {
		t.Fatalf("versions: schema=%d pragma=%d envelope=%d", version, pragma, envelope)
	}
	if got := usage(t, s, "one"); got != 0 {
		t.Fatalf("migration usage = %d", got)
	}
	if p, ok, err := s.Load(t.Context(), scope, "old"); err != nil || !ok || p.Pairs[0] != snapshot().Pairs[0] {
		t.Fatalf("migrated snapshot: %v %v", ok, err)
	}
	if err := s.Publish(t.Context(), scope, "new", snapshot()); err != nil {
		t.Fatal(err)
	}
}
