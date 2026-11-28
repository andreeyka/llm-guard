package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRulesCheck(t *testing.T) {
	dir := t.TempDir()
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "local.yaml"), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := rulesCommand(args, &out, &errOut)
		return code, out.String(), errOut.String()
	}
	write("version: 2\nrules:\n  - {id: email, override: true, action: disabled}\n")
	before, _ := os.ReadDir(dir)
	if code, out, errOut := run("check", "-dir", dir); code != 0 || !strings.Contains(out, "local.yaml") || !strings.Contains(out, "ok: revision") {
		t.Fatal(code, out, errOut)
	}
	write("version: 2\nrules:\n  - {id: email, override: true, min_lenght: 3}\n")
	code, _, errOut := run("check", "-dir", dir)
	if code != 1 || !strings.Contains(errOut, "file   local.yaml") || !strings.Contains(errOut, "field  min_lenght") {
		t.Fatal(code, errOut)
	}
	if after, _ := os.ReadDir(dir); len(after) != len(before) {
		t.Fatal("check wrote files")
	}
	if code, _, _ := run("lint"); code != 2 {
		t.Fatal(code)
	}
}
