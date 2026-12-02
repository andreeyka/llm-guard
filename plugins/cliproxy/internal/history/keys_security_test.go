package history

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHistoryKeyRejectsWideKeyDir(t *testing.T) {
	for _, mode := range []os.FileMode{0755, 0750} {
		t.Run(mode.String(), func(t *testing.T) {
			base := t.TempDir()
			dir := filepath.Join(base, "keys")
			if err := os.Mkdir(dir, mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, mode); err != nil {
				t.Fatal(err)
			}
			_, err := (&fileKeys{dir: dir}).file("history-index.key", true)
			if err == nil {
				t.Fatal("accepted wide key directory")
			}
		})
	}
}

func TestHistoryKeyRejectsLinkedPaths(t *testing.T) {
	for _, linkDir := range []bool{false, true} {
		t.Run(map[bool]string{false: "file", true: "directory"}[linkDir], func(t *testing.T) {
			base := t.TempDir()
			dir := filepath.Join(base, "keys")
			target := filepath.Join(base, "target")
			if err := os.Mkdir(target, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(target, "history-index.key"), make([]byte, 32), 0600); err != nil {
				t.Fatal(err)
			}
			if linkDir {
				if err := os.Symlink(target, dir); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(target, "history-index.key"), filepath.Join(dir, "history-index.key")); err != nil {
					t.Fatal(err)
				}
			}
			_, err := (&fileKeys{dir: dir}).file("history-index.key", true)
			if err == nil {
				t.Fatal("accepted linked key path")
			}
		})
	}
}
