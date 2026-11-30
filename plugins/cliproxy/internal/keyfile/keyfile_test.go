package keyfile

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

var ownerPolicy = Policy{Size: 32, ForbidPerm: 077}

func writeKey(t *testing.T, path string, size int, perm fs.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, bytes.Repeat([]byte{42}, size), perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, perm); err != nil {
		t.Fatal(err)
	}
}

func TestCheckDirRejectsWideOrLinked(t *testing.T) {
	for _, mode := range []fs.FileMode{0700, 0750, 0755} {
		t.Run(mode.String(), func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, mode); err != nil {
				t.Fatal(err)
			}
			if err := CheckDir(dir); (err != nil) != (mode != 0700) {
				t.Fatalf("mode %v: %v", mode, err)
			}
		})
	}
	base := t.TempDir()
	link := filepath.Join(base, "linked")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	if err := CheckDir(link); err == nil {
		t.Fatal("accepted linked directory")
	}
	path := filepath.Join(base, "file")
	writeKey(t, path, 32, 0600)
	if err := CheckDir(path); err == nil {
		t.Fatal("accepted regular file as directory")
	}
}

func TestReadFileChecksOpenedFile(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int
		perm fs.FileMode
		bad  bool
	}{
		{"valid", 32, 0600, false}, {"group", 32, 0640, true}, {"world", 32, 0644, true},
		{"short", 31, 0600, true}, {"long", 33, 0600, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "key")
			writeKey(t, path, tc.size, tc.perm)
			b, err := ReadFile(path, ownerPolicy)
			if (err != nil) != tc.bad {
				t.Fatalf("unexpected error: %v", err)
			}
			if !tc.bad && !bytes.Equal(b, bytes.Repeat([]byte{42}, 32)) {
				t.Fatal("wrong key")
			}
		})
	}
	t.Run("symlink", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "key")
		writeKey(t, path, 32, 0600)
		link := filepath.Join(dir, "link")
		if err := os.Symlink(path, link); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadFile(link, ownerPolicy); err == nil {
			t.Fatal("accepted symlink")
		}
		p := ownerPolicy
		p.AllowSymlink = true
		if _, err := ReadFile(link, p); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("fifo", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "fifo")
		if err := syscall.Mkfifo(path, 0600); err != nil {
			t.Skipf("Mkfifo unavailable: %v", err)
		}
		if _, err := ReadFile(path, ownerPolicy); err == nil {
			t.Fatal("accepted FIFO")
		}
	})
}

func TestLoadOrCreateRaceRereadsWithChecks(t *testing.T) {
	for _, tc := range []struct {
		name   string
		size   int
		perm   fs.FileMode
		linked bool
		bad    bool
	}{
		{"private", 32, 0600, false, false}, {"wide", 32, 0644, false, true},
		{"short", 31, 0600, false, true}, {"long", 33, 0600, false, true}, {"linked", 32, 0600, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "marker.key")
			if tc.linked {
				target := filepath.Join(dir, "target")
				writeKey(t, target, tc.size, tc.perm)
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			} else {
				writeKey(t, path, tc.size, tc.perm)
			}
			// Enter directly after the initial missing-file read to force Link's ErrExist branch.
			b, err := createKey(dir, "marker.key", ".marker-*.key", 32)
			if (err != nil) != tc.bad {
				t.Fatalf("unexpected error: %v", err)
			}
			if !tc.bad && !bytes.Equal(b, bytes.Repeat([]byte{42}, 32)) {
				t.Fatal("did not load winner")
			}
			matches, err := filepath.Glob(filepath.Join(dir, ".marker-*.key"))
			if err != nil || len(matches) != 0 {
				t.Fatalf("temporary files remain: %v, %v", matches, err)
			}
		})
	}
}

func TestLoadOrCreateCreatesOwnerOnly(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	b, err := LoadOrCreate(dir, "marker.key", ".marker-*.key", 32, true)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]fs.FileMode{dir: 0700, filepath.Join(dir, "marker.key"): 0600} {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != want {
			t.Fatalf("%s: %v", path, st.Mode())
		}
	}
	again, err := LoadOrCreate(dir, "marker.key", ".marker-*.key", 32, true)
	if err != nil || len(b) != 32 || !bytes.Equal(b, again) {
		t.Fatalf("key not preserved: %v", err)
	}
	missing := filepath.Join(t.TempDir(), "absent")
	if _, err := LoadOrCreate(missing, "key", ".key-*", 32, false); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
	if _, err := os.Stat(missing); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("created directory on read: %v", err)
	}
}

func TestReadFilePolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tls.key")
	writeKey(t, path, 32, 0640)
	for _, tc := range []struct {
		p   Policy
		bad bool
	}{
		{Policy{MaxBytes: 32, ForbidPerm: 0027}, false},
		{Policy{MaxBytes: 31, ForbidPerm: 0027}, true},
		{Policy{MaxBytes: 33, ForbidPerm: 0077}, true},
		{Policy{Size: 32, MaxBytes: 1, ForbidPerm: 0027}, false},
		{Policy{}, true},
		{Policy{Size: -1, MaxBytes: 32}, true},
	} {
		if _, err := ReadFile(path, tc.p); (err != nil) != tc.bad {
			t.Fatalf("policy %+v: %v", tc.p, err)
		}
	}
}

// These tests replace syncDir and must remain sequential.
func TestExistingKeySyncsDirectory(t *testing.T) {
	for _, race := range []bool{false, true} {
		for _, syncFails := range []bool{false, true} {
			name := "reload"
			if race {
				name = "link_exists"
			}
			if syncFails {
				name += "_sync_error"
			}
			t.Run(name, func(t *testing.T) {
				dir := t.TempDir()
				if err := os.Chmod(dir, 0700); err != nil {
					t.Fatal(err)
				}
				writeKey(t, filepath.Join(dir, "marker.key"), 32, 0600)
				original := syncDir
				t.Cleanup(func() { syncDir = original })
				calls := 0
				syncErr := errors.New("directory sync failed")
				syncDir = func(got string) error {
					calls++
					if got != dir {
						t.Fatalf("synced %q, want %q", got, dir)
					}
					if syncFails {
						return syncErr
					}
					return original(got)
				}
				var b []byte
				var err error
				if race {
					// The winning creator linked its file but has not synced the directory.
					b, err = createKey(dir, "marker.key", ".marker-*.key", 32)
				} else {
					// A previous process exited between Link and directory Sync.
					b, err = LoadOrCreate(dir, "marker.key", ".marker-*.key", 32, true)
				}
				if calls != 1 {
					t.Fatalf("directory synced %d times, want 1", calls)
				}
				if syncFails {
					if !errors.Is(err, syncErr) {
						t.Fatalf("lost sync error: %v", err)
					}
				} else if err != nil || !bytes.Equal(b, bytes.Repeat([]byte{42}, 32)) {
					t.Fatalf("winner key not loaded: %v", err)
				}
			})
		}
	}
}
