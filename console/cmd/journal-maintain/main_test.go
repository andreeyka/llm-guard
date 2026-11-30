package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/journal"
)

func fixture(t *testing.T) (string, journal.FileKeys) {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "journal")
	k := journal.FileKeys{Dir: filepath.Join(root, "keys"), Epoch: "1"}
	s, err := journal.Open(dir, time.Hour, time.Now, k)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Put(context.Background(), journal.Record{ID: "old", Finished: time.Now().Add(-100 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	return dir, k
}
func TestMaintainEpochsNeedsNoKeyDir(t *testing.T) {
	dir, _ := fixture(t)
	before, err := os.ReadFile(filepath.Join(dir, "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err = run(context.Background(), []string{"--dir", dir, "--action", "epochs"}); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(filepath.Join(dir, "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("epochs changed database")
	}
}
func TestMaintainRewrapRefusesUnknownEpoch(t *testing.T) {
	dir, k := fixture(t)
	err := run(context.Background(), []string{"--dir", dir, "--key-dir", k.Dir, "--action", "rewrap", "--epoch", "typo"})
	if err == nil || !strings.Contains(err.Error(), "switch a host") {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(k.Dir, "journal-typo.key")); !os.IsNotExist(err) {
		t.Fatal("created unknown key")
	}
}
func TestMaintainRewrapPreservesOldFlows(t *testing.T) {
	dir, k := fixture(t)
	k.Epoch = "2"
	host, err := journal.Open(dir, time.Hour, time.Now, k)
	if err != nil {
		t.Fatal(err)
	}
	if err = host.Close(); err != nil {
		t.Fatal(err)
	}
	if err := run(context.Background(), []string{"--dir", dir, "--key-dir", k.Dir, "--action", "rewrap", "--epoch", "2"}); err != nil {
		t.Fatal(err)
	}
	report, err := journal.Inspect(context.Background(), dir, "2")
	if err != nil {
		t.Fatal(err)
	}
	if report.References["1"] != 0 || report.References["2"] == 0 {
		t.Fatal(report)
	}
}
