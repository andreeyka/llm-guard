package journal

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func fingerprintFixture(t *testing.T) (*Store, FileKeys, string) {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "journal")
	k := FileKeys{Dir: filepath.Join(root, "keys"), Epoch: "1"}
	s, err := Open(dir, 30*24*time.Hour, time.Now, k)
	must(t, err)
	t.Cleanup(func() { s.Close() })
	return s, k, dir
}
func assertNoFingerprintOnDisk(t *testing.T, dir string, key []byte) {
	t.Helper()
	for _, suffix := range []string{"", "-wal", "-shm"} {
		b, err := os.ReadFile(filepath.Join(dir, "journal.db") + suffix)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		must(t, err)
		if bytes.Contains(b, key) {
			t.Errorf("fingerprint key in journal.db%s", suffix)
		}
	}
}
func TestFingerprintKeyNotInDatabaseFiles(t *testing.T) {
	s, k, dir := fingerprintFixture(t)
	must(t, s.Put(context.Background(), Record{ID: "f", Hits: []Hit{{ID: "h", RuleID: "r", Original: "ada"}}}))
	var n int
	must(t, s.db.QueryRow("SELECT count(*) FROM meta WHERE key='value_salt'").Scan(&n))
	if n != 0 {
		t.Error("value_salt remains in meta")
	}
	key, err := os.ReadFile(filepath.Join(k.Dir, "fingerprint.key"))
	must(t, err)
	st, err := os.Stat(filepath.Join(k.Dir, "fingerprint.key"))
	must(t, err)
	if st.Mode().Perm() != 0600 || len(key) != 32 {
		t.Fatal("invalid fingerprint key file")
	}
	assertNoFingerprintOnDisk(t, dir, key)
	must(t, s.Close())
	assertNoFingerprintOnDisk(t, dir, key)
}
func TestFingerprintMigrationFromSchema4(t *testing.T) {
	s, k, dir := fingerprintFixture(t)
	salt := bytes.Repeat([]byte{0xa7}, 32)
	m := hmac.New(sha256.New, salt)
	m.Write([]byte("ada"))
	fp := hex.EncodeToString(m.Sum(nil)[:8])
	must(t, s.SetVerdict(context.Background(), Verdict{Rule: "r", Value: fp, Verdict: VerdictConfirmed}))
	_, err := s.db.Exec("INSERT OR REPLACE INTO meta VALUES('value_salt',?); DELETE FROM meta WHERE key='fingerprint_key_check'; PRAGMA user_version=4", salt)
	must(t, err)
	must(t, s.Close())
	err = os.Remove(filepath.Join(k.Dir, "fingerprint.key"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	s, err = Open(dir, time.Hour, time.Now, k)
	must(t, err)
	defer s.Close()
	if s.Fingerprint("ada") != fp {
		t.Fatal("fingerprint changed")
	}
	var version, n int
	must(t, s.db.QueryRow("PRAGMA user_version").Scan(&version))
	must(t, s.db.QueryRow("SELECT count(*) FROM meta WHERE key='value_salt'").Scan(&n))
	if version != 5 || n != 0 {
		t.Fatalf("version=%d salt rows=%d", version, n)
	}
	vs, err := s.Verdicts(context.Background(), "r")
	must(t, err)
	if len(vs) != 1 || vs[0].Value != fp {
		t.Fatal(vs)
	}
	key, err := os.ReadFile(filepath.Join(k.Dir, "fingerprint.key"))
	must(t, err)
	if !bytes.Equal(key, salt) {
		t.Fatal("salt not preserved")
	}
	assertNoFingerprintOnDisk(t, dir, salt)
	must(t, s.Close())
	assertNoFingerprintOnDisk(t, dir, salt)
}
func TestFingerprintKeyMismatchFailsClosed(t *testing.T) {
	s, k, dir := fingerprintFixture(t)
	must(t, s.Close())
	must(t, os.WriteFile(filepath.Join(k.Dir, "fingerprint.key"), bytes.Repeat([]byte{42}, 32), 0600))
	reopened, err := Open(dir, time.Hour, time.Now, k)
	if reopened != nil {
		reopened.Close()
	}
	if !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("got %v", err)
	}
}
func TestFingerprintKeyMissingNeverRegenerated(t *testing.T) {
	s, k, dir := fingerprintFixture(t)
	must(t, s.Close())
	path := filepath.Join(k.Dir, "fingerprint.key")
	err := os.Remove(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	reopened, err := Open(dir, time.Hour, time.Now, k)
	if reopened != nil {
		reopened.Close()
	}
	if !errors.Is(err, ErrKeyUnavailable) {
		t.Errorf("got %v", err)
	}
	if _, err = os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("key regenerated")
	}
}
func TestFingerprintKeyRejectsSymlinkAndWidePerms(t *testing.T) {
	for _, kind := range []string{"symlink", "permissions"} {
		t.Run(kind, func(t *testing.T) {
			s, k, dir := fingerprintFixture(t)
			must(t, s.Close())
			path := filepath.Join(k.Dir, "fingerprint.key")
			must(t, os.WriteFile(path, bytes.Repeat([]byte{42}, 32), 0600))
			if kind == "symlink" {
				must(t, os.Rename(path, path+".real"))
				must(t, os.Symlink(path+".real", path))
			} else {
				must(t, os.Chmod(path, 0644))
			}
			reopened, err := Open(dir, time.Hour, time.Now, k)
			if reopened != nil {
				reopened.Close()
			}
			if !errors.Is(err, ErrKeyUnavailable) {
				t.Fatalf("got %v", err)
			}
		})
	}
}
func TestOpenDoesNotPrune(t *testing.T) {
	s, k, dir := fingerprintFixture(t)
	must(t, s.Put(context.Background(), Record{ID: "old", Finished: time.Now().Add(-100 * 24 * time.Hour)}))
	must(t, s.Close())
	s, err := Open(dir, 30*24*time.Hour, time.Now, k)
	must(t, err)
	defer s.Close()
	var n int
	must(t, s.db.QueryRow("SELECT count(*) FROM flows").Scan(&n))
	if n != 1 {
		t.Fatal("Open pruned old record")
	}
	must(t, s.Prune(context.Background()))
	must(t, s.db.QueryRow("SELECT count(*) FROM flows").Scan(&n))
	if n != 0 {
		t.Fatal("explicit Prune did not remove old record")
	}
}
