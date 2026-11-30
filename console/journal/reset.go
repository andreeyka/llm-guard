package journal

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// ClearLegacy explicitly destroys a schema-2 plaintext journal, including
// fingerprints and verdicts. Stop all hosts first. SQLite must acquire exclusive
// ownership before any deletion. No backup containing plaintext is created.
func ClearLegacy(ctx context.Context, dir string) error {
	path, err := filepath.Abs(filepath.Join(dir, "journal.db"))
	if err != nil {
		return err
	}
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return errors.New("journal must be a regular file")
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=rw&_busy_timeout=1000&_secure_delete=on"}
	db, err := sql.Open(journalDriver, u.String())
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var version int
	if err = db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version != 2 {
		return fmt.Errorf("clear-legacy requires schema 2; found %d", version)
	}
	// Switching out of WAL requires other users to release the database. Exclusive
	// mode retains the lock through commit, VACUUM and connection close.
	if _, err = db.ExecContext(ctx, "PRAGMA locking_mode=EXCLUSIVE; PRAGMA journal_mode=DELETE;"); err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// A write takes the exclusive lock before reading the table list.
	if _, err = tx.ExecContext(ctx, "UPDATE flows SET id=id WHERE 0"); err != nil {
		return err
	}
	if err = tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version != 2 {
		return errors.New("journal schema changed while acquiring exclusive lock")
	}
	rows, err := tx.QueryContext(ctx, "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
	if err != nil {
		return err
	}
	var tables []string
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			rows.Close()
			return err
		}
		tables = append(tables, name)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, name := range tables {
		if _, err = tx.ExecContext(ctx, `DROP TABLE "`+strings.ReplaceAll(name, `"`, `""`)+`"`); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, "PRAGMA user_version=0"); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, "VACUUM")
	return err
}
