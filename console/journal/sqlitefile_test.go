package journal

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestJournalOpenDoesNotChmodSymlinkTarget(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "journal.db")); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, time.Hour, time.Now)
	if s != nil {
		s.Close()
	}
	if err == nil {
		t.Error("accepted symlink")
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0644 {
		t.Errorf("target mode changed to %o", info.Mode().Perm())
	}
}
