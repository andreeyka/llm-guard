// Package history connects the durable continuity store of the console
// (console/store, S10: SQLite, AES-256-GCM, key epochs, HMAC indexes) to the
// plugin as history.store: sqlite.
//
// Key material never comes from YAML. Three independent random 32-byte keys
// live in data_dir/keys, each in its own 0600 file (docs/console/state.md,
// "Ключи"):
//
//	marker.key                 marker HMAC key (engine KeyProvider, package guard)
//	history-index.key          index master of this installation
//	history-epoch-<epoch>.key  storage key of one epoch; old epochs stay for Lookup
//
// Rotation: set history.epoch to a new name; the plugin creates its key, the
// store rewraps live chains in the background, and an old epoch file may be
// removed once the store reports no references to it.
package history

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sync"

	"github.com/andreeyka/llm-guard/console/store"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/plugins/cliproxy/internal/guard"
	"github.com/andreeyka/llm-guard/plugins/cliproxy/internal/safego"
)

// Name is the history.store value of the durable store.
const Name = "sqlite"

const (
	keySize      = 32
	keyDir       = "keys"
	indexKeyFile = "history-index.key"
	defaultPath  = "history-v2.sqlite"
	defaultEpoch = "1"
)

var epochName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// Register makes history.store: sqlite available.
func Register() error { return guard.RegisterStateStore(Name, Open) }

// Open is the guard.StateStoreFactory of the durable store: it opens the
// database, starts background maintenance and returns a close function that
// stops maintenance and closes the database.
func Open(ctx context.Context, c guard.StoreConfig) (engine.StateStore, func() error, error) {
	h := c.History
	epoch := h.Epoch
	if epoch == "" {
		epoch = defaultEpoch
	}
	if !epochName.MatchString(epoch) {
		return nil, nil, fmt.Errorf("history.epoch %q: use 1-64 letters, digits, '.', '_' or '-'", epoch)
	}
	path := h.Path
	if path == "" {
		path = defaultPath
	}
	path, err := c.ResolvePath(path)
	if err != nil {
		return nil, nil, fmt.Errorf("history.path: %w", err)
	}
	keys := &fileKeys{dir: filepath.Join(c.DataDir, keyDir), current: epoch}
	if _, err := keys.load(epoch, true); err != nil {
		return nil, nil, err
	}
	report := c.Report
	if report == nil {
		report = func(string) {}
	}
	s, err := store.Open(store.Options{
		Path:               path,
		TTL:                c.TTL,
		Keys:               keys,
		IndexKeys:          keys,
		Clock:              c.Clock,
		MaxPairs:           h.MaxPairs,
		MaxSnapshotBytes:   h.MaxSnapshotBytes,
		MaxEntriesPerChain: h.MaxEntriesPerChain,
		MaxEntriesPerScope: h.MaxEntriesPerScope,
		Readers:            h.Readers,
		OnMaintenanceError: func(error) { report("history_maintenance_error") },
	})
	if err != nil {
		return nil, nil, fmt.Errorf("history store: %w", err)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	safego.Spawn(c.Report, "history", func() {
		defer close(done)
		_ = s.Run(runCtx)
	})
	return s, sync.OnceValue(func() error {
		cancel()
		<-done
		return s.Close()
	}), nil
}

// fileKeys serves the storage and index keys from data_dir/keys.
type fileKeys struct {
	dir, current string
	mu           sync.Mutex
	cache        map[string][]byte
}

func (k *fileKeys) Current(context.Context, engine.Scope) (store.StorageKey, error) {
	b, err := k.load(k.current, false)
	if err != nil {
		return store.StorageKey{}, err
	}
	return store.StorageKey{ID: k.current, Bytes: b}, nil
}

func (k *fileKeys) Lookup(_ context.Context, _ engine.Scope, epoch string) (store.StorageKey, error) {
	if !epochName.MatchString(epoch) {
		return store.StorageKey{}, store.ErrKeyUnavailable
	}
	b, err := k.load(epoch, false)
	if err != nil {
		return store.StorageKey{}, store.ErrKeyUnavailable
	}
	return store.StorageKey{ID: epoch, Bytes: b}, nil
}

func (k *fileKeys) IndexKey(context.Context) ([]byte, error) {
	return k.file(indexKeyFile, true)
}

func (k *fileKeys) load(epoch string, create bool) ([]byte, error) {
	return k.file("history-epoch-"+epoch+".key", create)
}

// file returns a cached copy of a key file, creating it when allowed.
func (k *fileKeys) file(name string, create bool) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if b, ok := k.cache[name]; ok {
		return append([]byte(nil), b...), nil
	}
	path := filepath.Join(k.dir, name)
	if st, err := os.Stat(path); err == nil && st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("history key %s: permissions %v are wider than 0600", name, st.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) && create {
		b, err = createKey(k.dir, path)
	}
	if err != nil {
		return nil, fmt.Errorf("history key %s: %w", name, err)
	}
	if len(b) != keySize {
		return nil, fmt.Errorf("history key %s: want %d bytes, have %d", name, keySize, len(b))
	}
	if k.cache == nil {
		k.cache = map[string][]byte{}
	}
	k.cache[name] = b
	return append([]byte(nil), b...), nil
}

func createKey(dir, path string) ([]byte, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key := make([]byte, keySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(dir, ".history-*.key")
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
