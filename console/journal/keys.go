package journal

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var epochPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

// FileKeys stores independent random journal keys outside SQLite. Changing Epoch
// selects a new key; old files remain available to Lookup until rewrap completes.
type FileKeys struct{ Dir, Epoch string }

// Lookup reads the 32-byte key of epoch from Dir. It returns
// ErrKeyUnavailable for an invalid epoch name or a missing, malformed or
// group- or world-accessible key file.
func (k FileKeys) Lookup(_ context.Context, epoch string) (Key, error) {
	if !epochPattern.MatchString(epoch) {
		return Key{}, ErrKeyUnavailable
	}
	if err := checkKeyDirectory(k.Dir); err != nil {
		return Key{}, err
	}
	path := filepath.Join(k.Dir, "journal-"+epoch+".key")
	st, err := os.Lstat(path)
	if err != nil {
		return Key{}, ErrKeyUnavailable
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return Key{}, ErrKeyUnavailable
	}
	b, err := os.ReadFile(path)
	if err != nil || len(b) != 32 {
		return Key{}, ErrKeyUnavailable
	}
	return Key{ID: epoch, Bytes: b}, nil
}

// Current returns the key of the configured Epoch.
func (k FileKeys) Current(ctx context.Context) (Key, error) { return k.Lookup(ctx, k.Epoch) }

// Create explicitly provisions the current epoch. Existing keys are never
// replaced; hosts call this only for a new epoch, not to repair a missing key.
func (k FileKeys) Create() error { _, err := k.create(); return err }
func (k FileKeys) create() (bool, error) {
	if !epochPattern.MatchString(k.Epoch) {
		return false, errors.New("invalid journal key epoch")
	}

	if err := os.MkdirAll(k.Dir, 0700); err != nil {
		return false, err
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return false, err
	}
	created, err := writeKeyFile(k.Dir, "journal-"+k.Epoch+".key", b)
	if err != nil {
		return false, err
	}
	_, err = k.Current(context.Background())
	return created, err
}

// FingerprintKey reads the stable HMAC key independently of encryption epochs.
func (k FileKeys) FingerprintKey(_ context.Context) ([]byte, error) {
	if err := checkKeyDirectory(k.Dir); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKeyUnavailable, err)
	}
	path := filepath.Join(k.Dir, "fingerprint.key")
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return nil, ErrKeyUnavailable
	}
	b, err := os.ReadFile(path)
	if err != nil || len(b) != 32 {
		return nil, ErrKeyUnavailable
	}
	return b, nil
}
func (k FileKeys) createFingerprintKey(b []byte) error {
	if len(b) != 32 {
		return ErrKeyUnavailable
	}
	if _, err := writeKeyFile(k.Dir, "fingerprint.key", b); err != nil {
		return fmt.Errorf("%w: %v", ErrKeyUnavailable, err)
	}
	existing, err := k.FingerprintKey(context.Background())
	if err != nil {
		return err
	}
	if !hmac.Equal(existing, b) {
		return fmt.Errorf("%w: fingerprint key in %s does not match", ErrKeyUnavailable, k.Dir)
	}
	return nil
}

// writeKeyFile atomically publishes a durable key without replacing existing files.
func writeKeyFile(dir, name string, b []byte) (bool, error) {
	if err := checkKeyDirectory(dir); err != nil {
		return false, err
	}
	path := filepath.Join(dir, name)
	if _, err := os.Lstat(path); err == nil {
		// A previous process may have exited after Link but before directory Sync.
		return false, syncKeyDirectory(dir)
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	f, err := os.CreateTemp(dir, ".journal-key-")
	if err != nil {
		return false, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.Write(b); err != nil {
		return false, err
	}
	if err = f.Sync(); err != nil {
		return false, err
	}
	if err = f.Close(); err != nil {
		return false, err
	}
	if err = os.Link(f.Name(), path); err != nil && !errors.Is(err, os.ErrExist) {
		return false, err
	}
	created := err == nil
	return created, syncKeyDirectory(dir)
}

func syncKeyDirectory(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err = d.Sync(); err != nil {
		return fmt.Errorf("sync journal key: %w", err)
	}
	return nil
}

// DefaultKeyDir is a sibling, never a child, of the journal directory.
// Hosts normally provide their own directory alongside their other key stores.
func DefaultKeyDir(dir string) string {
	return filepath.Join(filepath.Dir(filepath.Clean(dir)), filepath.Base(filepath.Clean(dir))+"-keys")
}

func checkKeyDirectory(dir string) error {
	st, err := os.Stat(dir)
	if err != nil {
		return ErrKeyUnavailable
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return errors.New("journal key directory requires owner-only permissions")
	}
	return nil
}

// Resolve existing ancestors as well as leaf symlinks, including a destination
// which has not been created yet. Lexical checks alone miss symlink aliases.
func realPath(path string) (string, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(path)
	if err == nil {
		return real, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	parent := filepath.Dir(path)
	if parent == path {
		return "", err
	}
	parent, err = realPath(parent)
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(path)), nil
}
func validateKeyDir(dir, keyDir string) error {
	if keyDir == "" {
		return errors.New("journal key directory is required")
	}
	root, err := realPath(dir)
	if err != nil {
		return err
	}
	keys, err := realPath(keyDir)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(root, keys)
	if err != nil {
		return err
	}
	if rel == "." || rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return errors.New("journal key directory must be outside journal directory")
	}
	return nil
}
