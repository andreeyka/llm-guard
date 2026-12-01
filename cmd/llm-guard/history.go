package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"time"

	"github.com/andreeyka/llm-guard/console/store"
	"github.com/andreeyka/llm-guard/engine"
	"llm-guard/internal/access"
	"llm-guard/internal/config"
	"llm-guard/internal/securefs"
)

// history is the replacement history of continuations: the store the engine
// reads and publishes, and its maintenance.
type history struct {
	store engine.StateStore
	run   func(context.Context) // prunes expired chains until ctx ends
	close func() error
}

// openHistory opens state.store: the memory store by default, or the
// encrypted SQLite store (console/store) whose keys come from the environment.
func openHistory(cfg config.Config, keys *historyKeys) (*history, error) {
	if cfg.State.Store == config.StoreSQLite {
		return openSQLiteHistory(cfg.State, keys)
	}
	m, err := engine.NewMemoryStore(engine.MemoryStoreOptions{MaxBytes: engine.DefaultMemoryStoreMaxBytes, TTL: cfg.State.TTL})
	if err != nil {
		return nil, err
	}
	run := func(ctx context.Context) {
		t := time.NewTicker(min(cfg.State.TTL, time.Minute))
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				m.Prune()
			}
		}
	}
	return &history{store: m, run: run, close: func() error { return nil }}, nil
}

// historyKeys is the key source of the SQLite history. Data keys have
// immutable epochs named after the key itself: rotating LLM_GUARD_HISTORY_KEY
// starts a new epoch, and the previous keys listed in
// LLM_GUARD_HISTORY_KEY_PREVIOUS keep older chains readable until the store
// rewraps them. The index key never rotates.
type historyKeys struct {
	current  store.StorageKey
	previous map[string]store.StorageKey
	index    []byte
	secrets  []secret
}

func (k *historyKeys) Current(context.Context, engine.Scope) (store.StorageKey, error) {
	return k.current, nil
}

func (k *historyKeys) Lookup(_ context.Context, _ engine.Scope, id string) (store.StorageKey, error) {
	if id == k.current.ID {
		return k.current, nil
	}
	if key, ok := k.previous[id]; ok {
		return key, nil
	}
	return store.StorageKey{}, store.ErrKeyUnavailable
}

func (k *historyKeys) IndexKey(context.Context) ([]byte, error) { return k.index, nil }

func epochID(key []byte) string {
	sum := sha256.Sum256(append([]byte("llm-guard/history-epoch/v1\x00"), key...))
	return "h-" + hex.EncodeToString(sum[:8])
}

// loadHistoryKeys decodes history keys and exposes every occurrence to the
// process registry, including duplicate previous keys before map deduplication.
func loadHistoryKeys(getenv func(string) string) (*historyKeys, error) {
	data, err := config.SecretKey("LLM_GUARD_HISTORY_KEY", getenv("LLM_GUARD_HISTORY_KEY"))
	if err != nil {
		return nil, err
	}
	index, err := config.SecretKey("LLM_GUARD_HISTORY_INDEX_KEY", getenv("LLM_GUARD_HISTORY_INDEX_KEY"))
	if err != nil {
		return nil, err
	}
	keys := &historyKeys{current: store.StorageKey{ID: epochID(data), Bytes: data}, previous: map[string]store.StorageKey{}, index: index}
	keys.secrets = []secret{{"LLM_GUARD_HISTORY_KEY", access.KeyFromBytes(data)}, {"LLM_GUARD_HISTORY_INDEX_KEY", access.KeyFromBytes(index)}}
	if v := getenv("LLM_GUARD_HISTORY_KEY_PREVIOUS"); v != "" {
		for _, encoded := range strings.Split(v, ",") {
			old, err := config.SecretKey("LLM_GUARD_HISTORY_KEY_PREVIOUS", strings.TrimSpace(encoded))
			if err != nil {
				return nil, err
			}
			keys.previous[epochID(old)] = store.StorageKey{ID: epochID(old), Bytes: old}
			keys.secrets = append(keys.secrets, secret{"LLM_GUARD_HISTORY_KEY_PREVIOUS", access.KeyFromBytes(old)})
		}
	}
	return keys, nil
}

func openSQLiteHistory(c config.StateConfig, keys *historyKeys) (*history, error) {
	// A bare relative filename deliberately checks the working directory itself.
	if err := securefs.OwnerDir(filepath.Dir(c.Path)); err != nil {
		return nil, fmt.Errorf("history directory: %w", err)
	}
	s, err := store.Open(store.Options{Path: c.Path, TTL: c.TTL, Keys: keys, IndexKeys: keys,
		OnMaintenanceError: func(err error) { slog.Warn("history maintenance failed", "error", err) }})
	if err != nil {
		return nil, fmt.Errorf("open history: %w", err)
	}
	return &history{store: withHistoryRotationReport(s, keys.current.ID), run: func(ctx context.Context) { _ = s.Run(ctx) }, close: s.Close}, nil
}
