// Package securefs provides owner-only directories and durable atomic writes
// for files containing secrets.
package securefs

import (
	"fmt"
	"os"
	"path/filepath"
)

// OwnerDir creates dir with mode 0700 when missing and fails unless it is
// a directory that only its owner can access. Existing permissions are not changed.
// Relative paths are resolved from the working directory: passing "." checks
// that directory itself and rejects it if group or other permissions are set.
// In particular, filepath.Dir("history.sqlite") is ".", not a new private directory.
func OwnerDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s requires an owner-only directory", dir)
	}
	return nil
}

// WriteFile replaces name with data atomically: a 0600 temporary file in the
// same directory, fsync, rename, fsync of the directory. The parent must exist.
// A directory sync error is returned even though the replacement has occurred.
func WriteFile(name string, data []byte) error {
	dir := filepath.Dir(name)
	f, err := os.CreateTemp(dir, "."+filepath.Base(name)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(0o600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, name); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if closeErr := d.Close(); err == nil {
		err = closeErr
	}
	return err
}
