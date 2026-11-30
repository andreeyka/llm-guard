package journal

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
)

var epochPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

// FileKeys stores independent random journal keys outside SQLite. Changing Epoch
// selects a new key; old files remain available to Lookup until rewrap completes.
type FileKeys struct{ Dir, Epoch string }

func (k FileKeys) Lookup(_ context.Context, epoch string) (Key, error) {
	if !epochPattern.MatchString(epoch) {
		return Key{}, ErrKeyUnavailable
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
func (k FileKeys) Current(ctx context.Context) (Key, error) { return k.Lookup(ctx, k.Epoch) }

// Create explicitly provisions the current epoch. Existing keys are never
// replaced; hosts call this only for a new epoch, not to repair a missing key.
func (k FileKeys) Create() error {
	if !epochPattern.MatchString(k.Epoch) {
		return errors.New("invalid journal key epoch")
	}
	if err := os.MkdirAll(k.Dir, 0700); err != nil {
		return err
	}
	st, err := os.Stat(k.Dir)
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0077 != 0 {
		return errors.New("journal key directory requires owner-only permissions")
	}
	path := filepath.Join(k.Dir, "journal-"+k.Epoch+".key")
	if _, err := os.Lstat(path); err == nil {
		_, err = k.Current(context.Background())
		return err
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	b := make([]byte, 32)
	if _, err = rand.Read(b); err != nil {
		return err
	}
	f, err := os.CreateTemp(k.Dir, ".journal-key-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.Write(b); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Link(f.Name(), path); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	d, err := os.Open(k.Dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err = d.Sync(); err != nil {
		return fmt.Errorf("sync journal key: %w", err)
	}
	_, err = k.Current(context.Background())
	return err
}
