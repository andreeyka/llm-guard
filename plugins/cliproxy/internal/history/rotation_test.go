package history

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/store"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/plugins/cliproxy/internal/guard"
)

func TestHistoryRotationReportsPublishAndRenew(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	var reports []string
	s, closeStore, err := Open(t.Context(), guard.StoreConfig{DataDir: dir, TTL: time.Hour,
		Report: func(code string) { reports = append(reports, code) }})
	if err != nil {
		t.Fatal(err)
	}
	defer closeStore()
	db, err := sql.Open("sqlite3", filepath.Join(dir, defaultPath))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec("INSERT INTO state_epoch_usage VALUES(?,?)", defaultEpoch, 1<<30); err != nil {
		t.Fatal(err)
	}
	scope := engine.Scope{Tenant: "t", Client: "c", Backend: "b"}
	p := engine.StateSnapshot{ChainID: "chain"}
	for _, operation := range []func() error{
		func() error { return s.Publish(t.Context(), scope, "id", p) },
		func() error { return s.Renew(t.Context(), scope, "parent", "child", p) },
	} {
		reports = nil
		if err := operation(); !errors.Is(err, store.ErrRotationRequired) {
			t.Fatalf("error = %v", err)
		}
		if !slices.Contains(reports, "history_key_rotation_required") {
			t.Fatalf("missing rotation report: %v", reports)
		}
	}
}
