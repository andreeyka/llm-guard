package main

import (
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/console/store"
	"github.com/andreeyka/llm-guard/engine"
	"llm-guard/internal/config"
)

func encodedKey(b byte) string {
	k := make([]byte, 32)
	for i := range k {
		k[i] = b
	}
	return base64.StdEncoding.EncodeToString(k)
}

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// Marker, index and storage keys protect different things: any two equal
// keys refuse the start.
func TestHistoryKeysMustDiffer(t *testing.T) {
	project := make([]byte, 32)
	for i := range project {
		project[i] = 1
	}
	for name, vars := range map[string]map[string]string{
		"data=index":    {"LLM_GUARD_HISTORY_KEY": encodedKey(2), "LLM_GUARD_HISTORY_INDEX_KEY": encodedKey(2)},
		"data=project":  {"LLM_GUARD_HISTORY_KEY": encodedKey(1), "LLM_GUARD_HISTORY_INDEX_KEY": encodedKey(3)},
		"index=project": {"LLM_GUARD_HISTORY_KEY": encodedKey(2), "LLM_GUARD_HISTORY_INDEX_KEY": encodedKey(1)},
		"previous=data": {"LLM_GUARD_HISTORY_KEY": encodedKey(2), "LLM_GUARD_HISTORY_INDEX_KEY": encodedKey(3), "LLM_GUARD_HISTORY_KEY_PREVIOUS": encodedKey(4) + "," + encodedKey(2)},
		"missing index": {"LLM_GUARD_HISTORY_KEY": encodedKey(2)},
		"short":         {"LLM_GUARD_HISTORY_KEY": "c2hvcnQ=", "LLM_GUARD_HISTORY_INDEX_KEY": encodedKey(3)},
	} {
		if _, err := loadHistoryKeys(project, env(vars)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	keys, err := loadHistoryKeys(project, env(map[string]string{"LLM_GUARD_HISTORY_KEY": encodedKey(2), "LLM_GUARD_HISTORY_INDEX_KEY": encodedKey(3), "LLM_GUARD_HISTORY_KEY_PREVIOUS": encodedKey(4)}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(keys.current.ID, "h-") || keys.current.ID != epochID(keys.current.Bytes) {
		t.Fatal("epoch ID", keys.current.ID)
	}
	if _, err := keys.Lookup(t.Context(), engine.Scope{}, keys.current.ID); err != nil {
		t.Fatal(err)
	}
	if len(keys.previous) != 1 {
		t.Fatal("previous keys", keys.previous)
	}
	for id := range keys.previous {
		if _, err := keys.Lookup(t.Context(), engine.Scope{}, id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := keys.Lookup(t.Context(), engine.Scope{}, "h-unknown"); err != store.ErrKeyUnavailable {
		t.Fatal("unknown epoch", err)
	}
}

// state.store selects the history: memory by default, the encrypted SQLite
// store by configuration; both keep a published chain.
func TestOpenHistory(t *testing.T) {
	dir := t.TempDir()
	for _, source := range []string{"{}", "state: {store: sqlite, path: '" + filepath.Join(dir, "h", "history.sqlite") + "'}"} {
		cfg, err := config.Read(strings.NewReader(source))
		if err != nil {
			t.Fatal(err)
		}
		h, err := openHistory(cfg, nil, env(map[string]string{"LLM_GUARD_HISTORY_KEY": encodedKey(2), "LLM_GUARD_HISTORY_INDEX_KEY": encodedKey(3)}))
		if err != nil {
			t.Fatal(source, err)
		}
		scope := engine.Scope{Tenant: "default", Client: "c", Backend: "b"}
		snap := engine.StateSnapshot{Pairs: []engine.ReplacementPair{{Marker: "[dlp:login:x]", Original: "ada"}}}
		if err := h.store.Publish(t.Context(), scope, "A", snap); err != nil {
			t.Fatal(source, err)
		}
		if got, ok, err := h.store.Load(t.Context(), scope, "A"); err != nil || !ok || got.Pairs[0].Original != "ada" {
			t.Fatal(source, got, ok, err)
		}
		if err := h.close(); err != nil {
			t.Fatal(err)
		}
	}
	cfg, _ := config.Read(strings.NewReader("state: {store: sqlite, path: '" + filepath.Join(dir, "x.sqlite") + "'}"))
	if _, err := openHistory(cfg, nil, env(nil)); err == nil {
		t.Fatal("sqlite history opened without keys")
	}
}
