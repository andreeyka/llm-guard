// Package keyfile loads secret files with descriptor-based validation.
package keyfile

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"syscall"
)

// Policy describes how a secret file is opened and checked.
type Policy struct {
	MaxBytes     int64       // Read limit; Size > 0 overrides it.
	Size         int         // Exact length; zero accepts any length up to MaxBytes.
	AllowSymlink bool        // Permit a symlink in the final path component.
	ForbidPerm   fs.FileMode // Permission bits that must be clear.
}

// CheckDir requires a real directory with no group or other permissions.
func CheckDir(dir string) error {
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("key directory %s must be a real directory", dir)
	}
	if st.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("key directory %s: permissions %v are wider than 0700", dir, st.Mode().Perm())
	}
	return nil
}

// ReadFile opens once, checks the opened file, and reads from that descriptor.
func ReadFile(path string, p Policy) ([]byte, error) {
	limit := p.MaxBytes
	if p.Size > 0 {
		limit = int64(p.Size)
	}
	if p.Size < 0 || limit <= 0 || limit == math.MaxInt64 {
		return nil, fmt.Errorf("key file %s: invalid read limit", path)
	}
	flags := os.O_RDONLY | syscall.O_NONBLOCK
	if !p.AllowSymlink {
		flags |= syscall.O_NOFOLLOW
	}
	f, err := os.OpenFile(path, flags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("key file %s must be a regular file", path)
	}
	if st.Mode().Perm()&p.ForbidPerm != 0 {
		return nil, fmt.Errorf("key file %s: permissions %v include forbidden bits %o", path, st.Mode().Perm(), p.ForbidPerm)
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("key file %s: %w", path, err)
	}
	if p.Size > 0 && len(b) != p.Size {
		return nil, fmt.Errorf("key file %s: want %d bytes, have %d", path, p.Size, len(b))
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("key file %s exceeds %d bytes", path, limit)
	}
	return b, nil
}

func readKey(dir, name string, size int) ([]byte, error) {
	if err := CheckDir(dir); err != nil {
		return nil, err
	}
	return ReadFile(filepath.Join(dir, name), Policy{Size: size, ForbidPerm: 0077})
}

// LoadOrCreate loads an owner-only key, optionally creating it atomically.
func LoadOrCreate(dir, name, tmpPattern string, size int, create bool) ([]byte, error) {
	if size <= 0 || name == "." || filepath.Base(name) != name {
		return nil, fmt.Errorf("key file %s: invalid name or size", name)
	}
	b, err := readKey(dir, name, size)
	if err == nil && create {
		// A previous creator may have exited after Link but before directory Sync.
		return b, syncDir(dir)
	}
	if err == nil || !errors.Is(err, fs.ErrNotExist) || !create {
		return b, err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if err := CheckDir(dir); err != nil {
		return nil, err
	}
	return createKey(dir, name, tmpPattern, size)
}

func createKey(dir, name, tmpPattern string, size int) ([]byte, error) {
	key := make([]byte, size)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("key file %s: %w", name, err)
	}
	tmp, err := os.CreateTemp(dir, tmpPattern)
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if err := tmp.Chmod(0600); err != nil {
		return nil, err
	}
	if _, err := tmp.Write(key); err != nil {
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	// A concurrent creator's key must pass exactly the same checks.
	if err := os.Link(tmp.Name(), filepath.Join(dir, name)); err != nil {
		if errors.Is(err, fs.ErrExist) {
			b, err := readKey(dir, name, size)
			if err != nil {
				return nil, err
			}
			// The winner may not have synced its new directory entry yet.
			return b, syncDir(dir)
		}
		return nil, err
	}
	return key, syncDir(dir)
}

// syncDir makes a new key's directory entry durable across a power failure.
var syncDir = func(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
