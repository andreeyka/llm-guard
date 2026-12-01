package main

import (
	"bytes"
	"database/sql"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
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
	path := filepath.Join(t.TempDir(), "history.sqlite")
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
		logs.Reset()
		if err := operation(); !errors.Is(err, store.ErrRotationRequired) {
			t.Fatalf("error = %v", err)
		}
		if !strings.Contains(logs.String(), "history key rotation required") {
			t.Fatalf("missing actionable diagnostic: %q", logs.String())
		}
	}
}
