package journal

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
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
	dir, k, salt, fp := legacyFingerprintFixture(t)
	s, err := Open(dir, time.Hour, time.Now, k)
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

// legacyFingerprintFixture builds the v0.1.0 SQL layout directly, without Open
// or any schema-5 metadata. Ciphertext and table layouts are unchanged in v5.
func legacyFingerprintFixture(t *testing.T) (string, FileKeys, []byte, string) {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "journal")
	must(t, os.Mkdir(dir, 0700))
	k := FileKeys{Dir: filepath.Join(root, "keys"), Epoch: "1"}
	must(t, k.Create())
	uri := url.URL{Scheme: "file", Path: filepath.Join(dir, "journal.db"), RawQuery: "_journal_mode=WAL&_secure_delete=on&_synchronous=FULL"}
	must(t, os.WriteFile(filepath.Join(dir, "journal.db"), nil, 0600))
	db, err := sql.Open(journalDriver, uri.String())
	must(t, err)
	db.SetMaxOpenConns(1)
	_, err = db.Exec(schema + analysisSchema + rotationSchema + "PRAGMA user_version=4; INSERT INTO epoch_usage VALUES('1',0);")
	must(t, err)
	salt := bytes.Repeat([]byte{0xa7}, 32)
	_, err = db.Exec("INSERT INTO meta VALUES('value_salt',?)", salt)
	must(t, err)
	legacy := &Store{db: db, keys: k, salt: salt, now: time.Now, ttl: time.Hour}
	must(t, legacy.Put(context.Background(), Record{ID: "legacy", Hits: []Hit{{ID: "h", RuleID: "r", Original: "ada"}}}))
	m := hmac.New(sha256.New, salt)
	m.Write([]byte("ada"))
	fp := hex.EncodeToString(m.Sum(nil)[:8])
	must(t, legacy.SetVerdict(context.Background(), Verdict{Rule: "r", Value: fp, Verdict: VerdictConfirmed}))
	must(t, db.Close())
	return dir, k, salt, fp
}

func TestFingerprintMigrationRejectsWrongKeyDirectory(t *testing.T) {
	for _, exists := range []bool{false, true} {
		t.Run(fmt.Sprint(exists), func(t *testing.T) {
			dir, k, salt, _ := legacyFingerprintFixture(t)
			path := filepath.Join(dir, "journal.db")
			before, err := os.ReadFile(path)
			must(t, err)
			wrong := FileKeys{Dir: filepath.Join(filepath.Dir(dir), "wrong-keys"), Epoch: "1"}
			if exists {
				must(t, os.Mkdir(wrong.Dir, 0700))
			}
			s, err := Open(dir, time.Hour, time.Now, wrong)
			if s != nil {
				s.Close()
			}
			if !errors.Is(err, ErrKeyUnavailable) {
				t.Fatalf("Open error=%v", err)
			}
			after, err := os.ReadFile(path)
			must(t, err)
			if !bytes.Equal(before, after) {
				t.Error("failed Open changed journal.db")
			}
			files, err := os.ReadDir(wrong.Dir)
			if exists {
				must(t, err)
			} else if !errors.Is(err, os.ErrNotExist) {
				t.Error("created wrong key directory")
			}
			if len(files) != 0 {
				t.Errorf("created files in wrong directory: %v", files)
			}
			db, err := sql.Open(journalDriver, path)
			must(t, err)
			var version int
			var retained []byte
			must(t, db.QueryRow("PRAGMA user_version").Scan(&version))
			err = db.QueryRow("SELECT value FROM meta WHERE key='value_salt'").Scan(&retained)
			if err != nil || version != 4 || !bytes.Equal(retained, salt) {
				t.Errorf("migration committed: version=%d err=%v", version, err)
			}
			must(t, db.Close())
			s, err = Open(dir, time.Hour, time.Now, k)
			must(t, err)
			must(t, s.Close())
		})
	}
}

// A pinned snapshot prevents a truncating checkpoint even after the migration
// commits. Keep the reader connection alive after rollback so Close cannot hide
// a missing retry by checkpointing the last connection automatically.
func TestFingerprintMigrationRetriesBusyCheckpoint(t *testing.T) {
	dir, k, salt, _ := legacyFingerprintFixture(t)
	reader, err := sql.Open(journalDriver, filepath.Join(dir, "journal.db"))
	must(t, err)
	reader.SetMaxOpenConns(1)
	defer reader.Close()
	tx, err := reader.Begin()
	must(t, err)
	defer tx.Rollback()
	var stored []byte
	must(t, tx.QueryRow("SELECT value FROM meta WHERE key='value_salt'").Scan(&stored))
	for attempt := 0; attempt < 2; attempt++ {
		s, err := Open(dir, time.Hour, time.Now, k)
		if s != nil {
			s.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "checkpoint") {
			t.Errorf("attempt %d: expected pending checkpoint error, got %v", attempt, err)
		}
	}
	must(t, tx.Rollback())
	s, err := Open(dir, time.Hour, time.Now, k)
	must(t, err)
	defer s.Close()
	assertNoFingerprintOnDisk(t, dir, salt)
}

// Simulate a process exit after publishing the file but before syncing its
// directory. The retry must preserve this key and make its name durable.
func TestFingerprintKeyRetryAfterPublication(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "published-key")
	must(t, os.Mkdir(dir, 0700))
	key := bytes.Repeat([]byte{71}, 32)
	path := filepath.Join(dir, "fingerprint.key")
	must(t, os.WriteFile(path, key, 0600))
	k := FileKeys{Dir: dir, Epoch: "1"}
	must(t, k.createFingerprintKey(key))
	got, err := os.ReadFile(path)
	must(t, err)
	if !bytes.Equal(got, key) {
		t.Fatal("retry replaced published key")
	}
}

func TestFingerprintMigrationWithNewEpoch(t *testing.T) {
	dir, k, salt, fp := legacyFingerprintFixture(t)
	k.Epoch = "2"
	if _, err := k.Lookup(context.Background(), "2"); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatal("new epoch already exists", err)
	}
	s, err := Open(dir, time.Hour, time.Now, k)
	must(t, err)
	defer s.Close()
	_, err = k.Lookup(context.Background(), "2")
	must(t, err)
	if s.Fingerprint("ada") != fp {
		t.Fatal("fingerprint changed")
	}
	var version int
	must(t, s.db.QueryRow("PRAGMA user_version").Scan(&version))
	if version != 5 {
		t.Fatal(version)
	}
	must(t, s.Put(context.Background(), Record{ID: "new-epoch"}))
	var epoch string
	must(t, s.db.QueryRow("SELECT epoch FROM secrets WHERE owner='new-epoch' LIMIT 1").Scan(&epoch))
	if epoch != "2" {
		t.Fatal("new record used wrong epoch", epoch)
	}
	assertNoFingerprintOnDisk(t, dir, salt)
}

func TestFingerprintMigrationWithoutRecordedEpochs(t *testing.T) {
	dir, k, _, fp := legacyFingerprintFixture(t)
	path := filepath.Join(dir, "journal.db")
	db, err := sql.Open(journalDriver, path)
	must(t, err)
	_, err = db.Exec("DELETE FROM hits; DELETE FROM secrets; DELETE FROM flows; DELETE FROM versions; DELETE FROM epoch_usage; DELETE FROM epoch_heads")
	must(t, err)
	must(t, db.Close())
	before, err := os.ReadFile(path)
	must(t, err)
	k.Epoch = "2"
	s, err := Open(dir, time.Hour, time.Now, k)
	if s != nil {
		s.Close()
	}
	if !errors.Is(err, ErrKeyUnavailable) || !strings.Contains(err.Error(), "no recorded encryption epochs") {
		t.Errorf("expected explicit empty-journal migration error, got %v", err)
	}
	after, err := os.ReadFile(path)
	must(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("failed migration changed database")
	}
	if _, err = os.Stat(filepath.Join(k.Dir, "journal-2.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created an unverified epoch")
	}
	if _, err = os.Stat(filepath.Join(k.Dir, "fingerprint.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("published fingerprint key")
	}
	// Without recorded epochs, the operator must supply an existing configured
	// key. This explicitly authorizes the directory before moving the salt.
	must(t, k.Create())
	s, err = Open(dir, time.Hour, time.Now, k)
	must(t, err)
	defer s.Close()
	if s.Fingerprint("ada") != fp {
		t.Fatal("fingerprint changed")
	}
}

func TestFingerprintMigrationRejectsForeignKeyDirectory(t *testing.T) {
	for _, source := range []string{"secrets", "versions"} {
		t.Run(source, func(t *testing.T) {
			dir, k, salt, _ := legacyFingerprintFixture(t)
			path := filepath.Join(dir, "journal.db")
			if source == "versions" {
				key, err := k.Lookup(context.Background(), "1")
				must(t, err)
				encrypted, err := seal(key, versionID("r", "v1"), "rule_yaml", []byte("rule: retained"))
				must(t, err)
				db, err := sql.Open(journalDriver, path)
				must(t, err)
				_, err = db.Exec("DELETE FROM secrets; INSERT INTO versions VALUES('r','v1',?,'1')", encrypted)
				must(t, err)
				must(t, db.Close())
			}
			before, err := os.ReadFile(path)
			must(t, err)
			foreign := FileKeys{Dir: filepath.Join(filepath.Dir(dir), "foreign-keys"), Epoch: "1"}
			must(t, foreign.Create())
			originalKey, err := os.ReadFile(filepath.Join(foreign.Dir, "journal-1.key"))
			must(t, err)
			s, err := Open(dir, time.Hour, time.Now, foreign)
			if s != nil {
				s.Close()
			}
			if !errors.Is(err, ErrKeyUnavailable) {
				t.Errorf("expected key error, got %v", err)
			}
			after, err := os.ReadFile(path)
			must(t, err)
			if !bytes.Equal(before, after) {
				t.Error("failed Open changed journal.db")
			}
			files, err := os.ReadDir(foreign.Dir)
			must(t, err)
			if len(files) != 1 || files[0].Name() != "journal-1.key" {
				t.Errorf("foreign directory changed: %v", files)
			}
			retainedKey, err := os.ReadFile(filepath.Join(foreign.Dir, "journal-1.key"))
			must(t, err)
			if !bytes.Equal(originalKey, retainedKey) {
				t.Error("foreign encryption key changed")
			}
			db, err := sql.Open(journalDriver, path)
			must(t, err)
			var version int
			var retainedSalt []byte
			must(t, db.QueryRow("PRAGMA user_version").Scan(&version))
			err = db.QueryRow("SELECT value FROM meta WHERE key='value_salt'").Scan(&retainedSalt)
			if err != nil || version != 4 || !bytes.Equal(retainedSalt, salt) {
				t.Errorf("migration committed: version=%d err=%v", version, err)
			}
			must(t, db.Close())
			s, err = Open(dir, time.Hour, time.Now, k)
			must(t, err)
			must(t, s.Close())
		})
	}
}
