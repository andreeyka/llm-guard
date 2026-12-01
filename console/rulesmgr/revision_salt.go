package rulesmgr

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

const revisionSaltFile = ".revision-salt"

var processRevisionSalt = sync.OnceValue(func() []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
})
var revisionSaltWarning sync.Once

func temporaryRevisionSalt() []byte {
	revisionSaltWarning.Do(func() { slog.Warn("rules revision salt is not persisted; revisions will change after process restart") })
	return processRevisionSalt()
}

// readRevisionSalt rejects leaf symlinks, checks the opened inode and never
// changes existing permissions.
func readRevisionSalt(path string) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() != 32 {
		return nil, fmt.Errorf("invalid revision salt file: %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(st, actual) || actual.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("revision salt changed while opening: %s", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, 33))
	if err != nil {
		return nil, err
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("invalid revision salt length: %s", path)
	}
	return b, nil
}

func unavailableSalt(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EROFS)
}

func (m *Manager) initRevisionSalt() error {
	dir, err := os.Lstat(m.ruleDir)
	if err != nil {
		if unavailableSalt(err) {
			m.salt = temporaryRevisionSalt()
			return nil
		}
		return err
	}
	if !dir.IsDir() {
		return fmt.Errorf("revision salt requires a regular directory: %s", m.ruleDir)
	}
	path := filepath.Join(m.ruleDir, revisionSaltFile)
	b, err := readRevisionSalt(path)
	if err == nil {
		m.salt = b
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if m.readOnly || dir.Mode().Perm()&0200 == 0 {
		m.salt = temporaryRevisionSalt()
		return nil
	}
	// As for journal keys, CreateTemp uses O_EXCL and 0600. Publish only a
	// fully written, synced inode via Link, which refuses an existing name.
	// Concurrent starters either publish or read the winner's complete salt.
	f, err := os.CreateTemp(m.ruleDir, ".revision-salt-")
	if err != nil {
		if unavailableSalt(err) {
			m.salt = temporaryRevisionSalt()
			return nil
		}
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	b = make([]byte, 32)
	if _, err = rand.Read(b); err != nil {
		return err
	}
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
		if unavailableSalt(err) {
			m.salt = temporaryRevisionSalt()
			return nil
		}
		return err
	}
	d, err := os.Open(m.ruleDir)
	if err != nil {
		return err
	}
	err = d.Sync()
	closeErr := d.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	m.salt, err = readRevisionSalt(path)
	return err
}
