//go:build fixture_v3

package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Copy this generator into a checkout at b6d4c21 (schema 3), then run:
// go test -tags fixture_v3 ./console/store -run TestGenerateSchemaV3
func TestGenerateSchemaV3(t *testing.T) {
	if schemaVersion != 3 {
		t.Fatal("run this generator on the schema-3 baseline")
	}
	if err := os.MkdirAll("testdata", 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(privateTempDir(t), "state.db")
	s := openTest(t, path, keys(), func() time.Time { return time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC) })
	if err := s.Publish(t.Context(), scope, "old", snapshot()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile("testdata/state-v3.db", data, 0600); err != nil {
		t.Fatal(err)
	}
}
