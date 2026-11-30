package journal

import (
	"database/sql"
	"github.com/mattn/go-sqlite3"
)

const journalDriver = "llm_guard_journal_sqlite3"

func init() {
	// Configure every connection, including replacements after cancellation or
	// driver errors, and the connection used by legacy plaintext cleanup.
	sql.Register(journalDriver, &sqlite3.SQLiteDriver{ConnectHook: func(c *sqlite3.SQLiteConn) error {
		_, err := c.Exec("PRAGMA temp_store=MEMORY; PRAGMA synchronous=FULL", nil)
		return err
	}})
}
