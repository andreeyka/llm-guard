package rulehistory

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestRuleHistoryOpenRejectsSymlink(t *testing.T) {
	dir := privateTempDir(t)
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, nil, 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "history.db")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if s != nil {
		s.Close()
	}
	if err == nil {
		t.Fatal("accepted symlink")
	}
}
func TestFindRejectsNonPositiveLimit(t *testing.T) {
	s, err := Open(filepath.Join(privateTempDir(t), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, limit := range []int{0, -1} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("Find panicked: %v", r)
				}
			}()
			_, err := s.Find(t.Context(), Filter{}, limit, 0)
			if !errors.Is(err, ErrInvalidLimit) {
				t.Fatalf("error=%v, want ErrInvalidLimit", err)
			}
		})
	}
}

func privateTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}
