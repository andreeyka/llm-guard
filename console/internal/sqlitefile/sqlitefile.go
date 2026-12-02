// Package sqlitefile prepares private database files and configures every SQLite connection.
package sqlitefile

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"syscall"

	"github.com/mattn/go-sqlite3"
)

const Driver = "llm_guard_sqlite3"

func init() {
	sql.Register(Driver, &sqlite3.SQLiteDriver{ConnectHook: func(c *sqlite3.SQLiteConn) error {
		_, err := c.Exec("PRAGMA temp_store=MEMORY; PRAGMA secure_delete=ON; PRAGMA synchronous=FULL", nil)
		return err
	}})
}

// Prepare creates or validates a database without changing existing permissions.
// The parent must not be a symlink or writable by group/others; ownerOnlyDir
// additionally disallows all group/other access. Ancestor directories must be
// trusted: SQLite subsequently opens the validated path itself.
func Prepare(path string, ownerOnlyDir bool) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(abs)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	mask := os.FileMode(0022)
	if ownerOnlyDir {
		mask = 0077
	}
	if !info.IsDir() {
		return "", fmt.Errorf("database directory %s must be a real directory, not a symlink (found %s)", dir, info.Mode())
	}
	if info.Mode().Perm()&mask != 0 {
		required := "no group/other write"
		if ownerOnlyDir {
			required = "0700 or narrower (owner-only)"
		}
		return "", fmt.Errorf("database directory %s has permissions %04o; require %s; run chmod 700 %q", dir, info.Mode().Perm(), required, dir)
	}
	f, err := os.OpenFile(abs, os.O_CREATE|os.O_EXCL|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err == nil {
		if err = f.Close(); err != nil {
			return "", err
		}
		return abs, nil
	}
	if !errors.Is(err, os.ErrExist) {
		return "", err
	}
	info, err = os.Lstat(abs)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("database %s must be a regular file, not a symlink (found %s)", abs, info.Mode())
	}
	if info.Mode().Perm()&0077 != 0 {
		return "", fmt.Errorf("database %s has permissions %04o; require 0600 or narrower; run chmod 600 %q", abs, info.Mode().Perm(), abs)
	}
	return abs, nil
}

// URI encodes a prepared absolute path and connection options without interpreting
// special characters in the filename as query parameters.
func URI(abs string, q url.Values) string {
	u := url.URL{Scheme: "file", Path: abs, RawQuery: q.Encode()}
	return u.String()
}
