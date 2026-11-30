package guard

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/andreeyka/llm-guard/engine"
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
	path := filepath.Join(dir, keyFile)
	if st, err := os.Stat(path); err == nil && st.Mode().Perm()&0o077 != 0 {
		return fileKeys{}, fmt.Errorf("marker key %s: permissions %v are wider than 0600", path, st.Mode().Perm())
	}
	key, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		key, err = createKey(dir, path)
	}
	if err != nil {
		return fileKeys{}, fmt.Errorf("marker key: %w", err)
	}
	if len(key) != keySize {
		return fileKeys{}, fmt.Errorf("marker key %s: want %d bytes, have %d", path, keySize, len(key))
	}
	sum := sha256.Sum256(key)
	return fileKeys{engine.KeyMaterial{ID: hex.EncodeToString(sum[:8]), Bytes: key}}, nil
}

func createKey(dir, path string) ([]byte, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key := make([]byte, keySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(dir, ".marker-*.key")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return nil, err
	}
	if _, err := tmp.Write(key); err != nil {
		tmp.Close()
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	// Link fails if a concurrent start already created the key; read theirs.
	if err := os.Link(tmp.Name(), path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return os.ReadFile(path)
		}
		return nil, err
	}
	return key, syncDir(dir)
}

// syncDir makes a new key's directory entry durable: without it a power
// failure can leave a missing or empty key and unreadable history.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
