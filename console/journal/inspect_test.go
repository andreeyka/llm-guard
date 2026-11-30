package journal

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestInspectIsReadOnly(t *testing.T) {
	s, k, dir := fingerprintFixture(t)
	k.Epoch = "2"
	must(t, s.Close())
	s, err := Open(dir, time.Hour, time.Now, k)
	must(t, err)
	must(t, s.Put(context.Background(), Record{ID: "old", Finished: time.Now().Add(-100 * 24 * time.Hour)}))
	_, err = s.db.Exec("INSERT INTO epoch_heads VALUES('1','2')")
	must(t, err)
	must(t, s.Close())
	path := filepath.Join(dir, "journal.db")
	before, err := os.ReadFile(path)
	must(t, err)
	keys, err := os.ReadDir(k.Dir)
	must(t, err)
	report, err := Inspect(context.Background(), dir, "1")
	must(t, err)
	if report.SchemaVersion != 5 || report.Active != "2" || report.References["2"] == 0 || report.Usage["2"] == 0 {
		t.Fatal(report)
	}
	after, err := os.ReadFile(path)
	must(t, err)
	afterKeys, err := os.ReadDir(k.Dir)
	must(t, err)
	if !bytes.Equal(before, after) || !reflect.DeepEqual(keys, afterKeys) {
		t.Fatal("Inspect changed database or keys")
	}
}
func TestInspectSchema3(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open(journalDriver, filepath.Join(dir, "journal.db"))
	must(t, err)
	_, err = db.Exec(schema + "PRAGMA user_version=3; INSERT INTO secrets VALUES('old','path','2',x'01')")
	must(t, err)
	must(t, db.Close())
	report, err := Inspect(context.Background(), dir, "1")
	must(t, err)
	if report.SchemaVersion != 3 || report.Active != "1" || report.References["2"] != 1 {
		t.Fatal(report)
	}
	db, err = sql.Open(journalDriver, filepath.Join(dir, "journal.db"))
	must(t, err)
	defer db.Close()
	var version int
	must(t, db.QueryRow("PRAGMA user_version").Scan(&version))
	if version != 3 {
		t.Fatal(version)
	}
}
