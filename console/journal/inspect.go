package journal

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
)

// EpochReport describes a journal without consulting its key provider.
type EpochReport struct {
	SchemaVersion int              `json:"schema_version"`
	Active        string           `json:"active_epoch"`
	References    map[string]int64 `json:"references"`
	Usage         map[string]int64 `json:"usage,omitempty"`
}

// Inspect reads a consistent snapshot without migrating or pruning the journal.
// Stop hosts before offline inspection: switching to a live WAL during the
// filesystem checks below is unsupported.
func Inspect(ctx context.Context, dir, baseEpoch string) (EpochReport, error) {
	var report EpochReport
	path, err := filepath.Abs(filepath.Join(dir, "journal.db"))
	if err != nil {
		return report, err
	}
	st, err := os.Lstat(path)
	if err != nil {
		return report, err
	}
	if !st.Mode().IsRegular() {
		return report, errors.New("journal must be a regular file")
	}
	uri := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_query_only=on&_busy_timeout=2500"}
	// An immutable, checkpointed database needs neither WAL nor shared memory.
	// Never use immutable mode for a nonempty WAL: SQLite would ignore its data.
	wal, walErr := os.Lstat(path + "-wal")
	if errors.Is(walErr, os.ErrNotExist) || walErr == nil && wal.Mode().IsRegular() && wal.Size() == 0 {
		uri.RawQuery += "&immutable=1"
	} else {
		if walErr != nil {
			return report, walErr
		}
		if !wal.Mode().IsRegular() {
			return report, errors.New("journal WAL must be a regular file")
		}
		shm, err := os.Lstat(path + "-shm")
		if err != nil || !shm.Mode().IsRegular() {
			return report, errors.New("journal WAL inspection requires existing shared memory; stop hosts and checkpoint before inspecting")
		}
	}

	db, err := sql.Open(journalDriver, uri.String())
	if err != nil {
		return report, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return report, err
	}
	defer tx.Rollback()
	if err = tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&report.SchemaVersion); err != nil {
		return report, err
	}
	if report.SchemaVersion < 3 || report.SchemaVersion > schemaVersion {
		return report, fmt.Errorf("unsupported journal schema %d", report.SchemaVersion)
	}
	readCounts := func(query string) (map[string]int64, error) {
		rows, err := tx.QueryContext(ctx, query)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		out := map[string]int64{}
		for rows.Next() {
			var epoch string
			var n int64
			if err = rows.Scan(&epoch, &n); err != nil {
				return nil, err
			}
			out[epoch] = n
		}
		return out, rows.Err()
	}
	report.References, err = readCounts("SELECT epoch,count(*) FROM (SELECT epoch FROM secrets UNION ALL SELECT epoch FROM versions) GROUP BY epoch")
	if err != nil {
		return report, err
	}
	hasTable := func(name string) (bool, error) {
		var n int
		err := tx.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?", name).Scan(&n)
		return n != 0, err
	}
	report.Active = baseEpoch
	heads, err := hasTable("epoch_heads")
	if err != nil {
		return report, err
	}
	if heads {
		err = tx.QueryRowContext(ctx, "SELECT active FROM epoch_heads WHERE base=?", baseEpoch).Scan(&report.Active)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return report, err
		}
	}
	usage, err := hasTable("epoch_usage")
	if err != nil {
		return report, err
	}
	if usage {
		report.Usage, err = readCounts("SELECT epoch,seals FROM epoch_usage")
		if err != nil {
			return report, err
		}
	}
	return report, tx.Commit()
}
