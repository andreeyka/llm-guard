package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"llm-guard/internal/config"
)

func TestJournalKeyDirectory(t *testing.T) {
	for _, custom := range []bool{false, true} {
		t.Run(map[bool]string{false: "default", true: "configured"}[custom], func(t *testing.T) {
			root := t.TempDir()
			cfg := config.Config{CADir: filepath.Join(root, "ca"), Journal: config.JournalConfig{Dir: filepath.Join(root, "journal"), TTL: config.Retention(time.Hour)}}
			want := filepath.Join(root, ".llm-guard-keys", "journal")
			if custom {
				want = filepath.Join(root, "vault")
				cfg.Journal.KeyDir = want
			}
			s, err := openJournal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			st, err := os.Stat(filepath.Join(want, "journal-1.key"))
			if err != nil || st.Mode().Perm() != 0600 {
				t.Fatal(st, err)
			}
			cfg.Journal.KeyDir = filepath.Join(cfg.Journal.Dir, "vault")
			if bad, err := openJournal(cfg); err == nil {
				bad.Close()
				t.Fatal("nested key directory accepted")
			}
		})
	}
}
