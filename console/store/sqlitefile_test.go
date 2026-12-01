package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

func TestStoreSecureDelete(t *testing.T) {
	s := openTest(t, filepath.Join(privateTempDir(t), "state.db"), keys(), nil)
	for _, db := range []*sql.DB{s.db, s.readDB} {
		var got int
		if err := db.QueryRow("PRAGMA secure_delete").Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != 1 {
			t.Errorf("secure_delete=%d, want 1", got)
		}
	}
}

func privateTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}
