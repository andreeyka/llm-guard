// A real c-shared link check; build from console with:
// go build -buildmode=c-shared -o /path/state-store.so ./store/testdata/cshared
package main

import "C"
import (
	"context"
	"github.com/andreeyka/llm-guard/console/store"
	"github.com/andreeyka/llm-guard/engine"
	"os"
	"path/filepath"
	"time"
)

type probeKeys struct{}

func (probeKeys) IndexKey(context.Context) ([]byte, error) {
	k := make([]byte, 32)
	k[0] = 99
	return k, nil
}

func (probeKeys) Current(context.Context, engine.Scope) (store.StorageKey, error) {
	return store.StorageKey{ID: "probe-only", Bytes: make([]byte, 32)}, nil
}
func (k probeKeys) Lookup(ctx context.Context, scope engine.Scope, _ string) (store.StorageKey, error) {
	return k.Current(ctx, scope)
}

//export StateStoreABIProbe
func StateStoreABIProbe() C.int {
	dir, err := os.MkdirTemp("", "s10-cshared-")
	if err != nil {
		return 0
	}
	defer os.RemoveAll(dir)
	s, err := store.Open(store.Options{Path: filepath.Join(dir, "state.db"), TTL: time.Hour, IndexKeys: probeKeys{}, Keys: probeKeys{}})
	if err != nil {
		return 0
	}
	defer s.Close()
	ctx := context.Background()
	scope := engine.Scope{Tenant: "probe", Client: "probe", Backend: "probe"}
	p := engine.StateSnapshot{Pairs: []engine.ReplacementPair{{Marker: "marker", Original: "synthetic"}}}
	if err = s.Publish(ctx, scope, "response", p); err != nil {
		return 0
	}
	got, ok, err := s.Load(ctx, scope, "response")
	if err != nil || !ok || got.Pairs[0] != p.Pairs[0] {
		return 0
	}
	return 1
}
func main() {}
