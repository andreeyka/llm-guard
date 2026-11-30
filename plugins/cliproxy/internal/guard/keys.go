package guard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"

	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/plugins/cliproxy/internal/keyfile"
)

const (
	keyDir  = "keys"
	keyFile = "marker.key"
	keySize = 32
)

// fileKeys provides one marker key per plugin instance, persisted in
// data_dir/keys/marker.key (32 raw bytes, mode 0600). The key never changes
// mid-exchange and is never exposed in status or events.
type fileKeys struct{ material engine.KeyMaterial }

func (k fileKeys) Current(context.Context, engine.Scope) (engine.KeyMaterial, error) {
	return engine.KeyMaterial{ID: k.material.ID, Bytes: append([]byte(nil), k.material.Bytes...)}, nil
}

// loadKeyFile reads the marker key, creating it on first start.
func loadKeyFile(dataDir string) (fileKeys, error) {
	dir := filepath.Join(dataDir, keyDir)
	key, err := keyfile.LoadOrCreate(dir, keyFile, ".marker-*.key", keySize, true)
	if err != nil {
		return fileKeys{}, fmt.Errorf("marker key: %w", err)
	}
	sum := sha256.Sum256(key)
	return fileKeys{engine.KeyMaterial{ID: hex.EncodeToString(sum[:8]), Bytes: key}}, nil
}
