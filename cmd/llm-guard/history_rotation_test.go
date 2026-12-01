package main

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/store"
	"github.com/andreeyka/llm-guard/engine"
	"llm-guard/internal/config"
)

func TestHistoryRotationReportsPublishAndRenew(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "history.sqlite")
	h, err := openSQLiteHistory(config.StateConfig{Path: path, TTL: time.Hour}, nil,
		env(map[string]string{"LLM_GUARD_HISTORY_KEY": encodedKey(2), "LLM_GUARD_HISTORY_INDEX_KEY": encodedKey(3)}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.close() })
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	keys, err := loadHistoryKeys(nil, env(map[string]string{"LLM_GUARD_HISTORY_KEY": encodedKey(2), "LLM_GUARD_HISTORY_INDEX_KEY": encodedKey(3)}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("INSERT INTO state_epoch_usage VALUES(?,?)", keys.current.ID, 1<<30); err != nil {
		t.Fatal(err)
	}
	scope := engine.Scope{Tenant: "t", Client: "c", Backend: "b"}
	p := engine.StateSnapshot{ChainID: "chain"}
	for _, operation := range []func() error{
		func() error { return h.store.Publish(t.Context(), scope, "id", p) },
		func() error { return h.store.Renew(t.Context(), scope, "parent", "child", p) },
	} {
		if err := operation(); !errors.Is(err, store.ErrRotationRequired) {
			t.Fatalf("error = %v", err)
		}
		if strings.Count(logs.String(), "history key rotation required") != 1 {
			t.Fatalf("want exactly one actionable diagnostic: %q", logs.String())
		}
	}
}

func TestHistoryRotationConcurrentWarnings(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	s := withHistoryRotationReport(nil, "first").(*historyRotationStore)
	if got := s.check(store.ErrStorage); got != store.ErrStorage {
		t.Fatalf("storage error changed: %v", got)
	}
	if got := s.check(nil); got != nil {
		t.Fatalf("success changed: %v", got)
	}
	if logs.Len() != 0 {
		t.Fatalf("unrelated result logged: %q", logs.String())
	}
	err := fmt.Errorf("wrapped: %w", store.ErrRotationRequired)
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			if got := s.check(err); got != err {
				t.Errorf("rotation error changed: %v", got)
			}
		})
	}
	wg.Wait()
	if strings.Count(logs.String(), "history key rotation required") != 1 {
		t.Fatalf("concurrent warnings: %q", logs.String())
	}
	// A separately opened history with a new immutable epoch gets its own warning.
	next := withHistoryRotationReport(nil, "second").(*historyRotationStore)
	next.check(err)
	if strings.Count(logs.String(), "history key rotation required") != 2 || !strings.Contains(logs.String(), "epoch=second") {
		t.Fatalf("new epoch warning missing: %q", logs.String())
	}
}
