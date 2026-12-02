package guard

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func TestRunPublicSelftest(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("run-public.sh selftest requires Linux utilities (including GNU stat)")
	}
	for _, tool := range []string{"bash", "python3", "locale", "mktemp", "dirname", "mkdir", "rm", "chmod", "cat", "grep", "sed", "stat", "cp", "cmp", "touch", "tr", "mv"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("run-public.sh selftest requires %s: %v", tool, err)
		}
	}
	tmp := t.TempDir()
	t.Setenv("GOTMPDIR", tmp)
	t.Setenv("TMPDIR", tmp)
	t.Setenv("LC_ALL", "C")
	t.Setenv("BASH_ENV", "")
	// Fail closed if the selftest accidentally reaches real network or build tools.
	for _, tool := range []string{"curl", "git", "go"} {
		if err := os.WriteFile(filepath.Join(tmp, tool), []byte("#!/bin/sh\necho unexpected external command >&2\nexit 99\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", tmp+string(os.PathListSeparator)+os.Getenv("PATH"))
	cmd := exec.CommandContext(t.Context(), "bash", filepath.Join("..", "..", "scripts", "run-public.sh"), "selftest")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("run-public.sh selftest: %v\n%s", err, out)
	}
}
