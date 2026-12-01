package rulesmgr

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestRevisionSaltPersistenceAndIsolation(t *testing.T) {
	dir := t.TempDir()
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, ".revision-salt")
	b, err := os.ReadFile(path)
	if err != nil || len(b) != 32 {
		t.Fatalf("salt: %d bytes, %v", len(b), err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("salt permissions", st, err)
	}
	again, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if m.Snapshot().Revision != again.Snapshot().Revision {
		t.Fatal("restart changed revision")
	}
	draft, err := m.Draft([]byte(inventory), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, salt := range [][]byte{draft.Current.Spec().RevisionSalt, draft.Candidate.Spec().RevisionSalt, draft.Alone.RevisionSalt} {
		if !bytes.Equal(salt, b) {
			t.Fatal("draft policy lost instance salt")
		}
	}
	spec := m.Snapshot().Spec()
	if !bytes.Equal(spec.RevisionSalt, b) {
		t.Fatal("policy spec lost persisted salt")
	}
	spec.RevisionSalt[0] ^= 1
	if !bytes.Equal(m.Snapshot().Spec().RevisionSalt, b) {
		t.Fatal("policy spec exposed mutable snapshot salt")
	}
	other, err := New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	if m.Snapshot().Revision == other.Snapshot().Revision {
		t.Fatal("instances share revision")
	}
	if err = m.Reload(); err != nil || m.Snapshot().Revision != again.Snapshot().Revision {
		t.Fatal("salt affected scan", err)
	}
}

func TestRevisionSaltConcurrentCreationAndFallback(t *testing.T) {
	dir := t.TempDir()
	var wg sync.WaitGroup
	salts := make(chan []byte, 8)
	for i := 0; i < 8; i++ {
		wg.Go(func() {
			m := &Manager{ruleDir: dir}
			if err := m.initRevisionSalt(); err != nil {
				t.Error(err)
				return
			}
			salts <- m.salt
		})
	}
	wg.Wait()
	close(salts)
	stored, err := os.ReadFile(filepath.Join(dir, revisionSaltFile))
	if err != nil {
		t.Fatal(err)
	}
	for salt := range salts {
		if !bytes.Equal(stored, salt) {
			t.Fatal("concurrent starters chose different salts")
		}
	}
	for _, kind := range []string{"missing", "readonly", "check"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			if kind == "missing" {
				dir = filepath.Join(dir, "absent")
			}
			if kind == "readonly" {
				if err := os.Chmod(dir, 0500); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { os.Chmod(dir, 0700) })
			}
			m := &Manager{ruleDir: dir, readOnly: kind == "check"}
			if err := m.initRevisionSalt(); err != nil {
				t.Fatal(err)
			}
			if len(m.salt) != 32 || !bytes.Equal(m.salt, processRevisionSalt()) {
				t.Fatal("no process fallback")
			}
			if _, err := os.Lstat(filepath.Join(dir, revisionSaltFile)); !os.IsNotExist(err) {
				t.Fatal("fallback created a salt file", err)
			}
		})
	}
}

func TestRevisionSaltRejectsUnsafeFiles(t *testing.T) {
	for _, kind := range []string{"symlink", "permissions", "length"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, ".revision-salt")
			if kind == "symlink" {
				target := filepath.Join(t.TempDir(), "target")
				if err := os.WriteFile(target, make([]byte, 32), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			} else {
				b := make([]byte, 32)
				if kind == "length" {
					b = b[:31]
				}
				if err := os.WriteFile(path, b, 0600); err != nil {
					t.Fatal(err)
				}
				if kind == "permissions" {
					if err := os.Chmod(path, 0644); err != nil {
						t.Fatal(err)
					}
				}
			}
			if _, err := New(dir, false); err == nil {
				t.Fatal("unsafe salt accepted")
			}
		})
	}
}
