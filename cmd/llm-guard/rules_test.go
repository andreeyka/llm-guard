package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRulesImportGitleaks(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "upstream.toml")
	data := []byte("[[rules]]\nid='new-rule'\nregex='(?i)new-[a-z]+'\n[[rules]]\nid='github-oauth'\npath='some/path'\n")
	if err := os.WriteFile(input, data, 0600); err != nil {
		t.Fatal(err)
	}
	var out, report bytes.Buffer
	run := func(args ...string) int {
		out.Reset()
		report.Reset()
		return rulesCommand(append([]string{"import-gitleaks"}, args...), &out, &report)
	}
	if code := run(input); code != 0 || !strings.HasPrefix(out.String(), "#") || !strings.Contains(out.String(), fmt.Sprintf("%x", sha256.Sum256(data))) ||
		!strings.Contains(out.String(), "upstream.toml") || !strings.Contains(out.String(), "action: observe") || !strings.Contains(report.String(), "path") {
		t.Fatal(code, out.String(), report.String())
	}
	layerDir := filepath.Join(dir, "rules.d")
	dest := filepath.Join(layerDir, "import.yaml")
	if code := run("-o", dest, input); code != 0 || out.Len() != 0 {
		t.Fatal(code, report.String())
	}
	var audit, auditErr bytes.Buffer
	if code := rulesCommand([]string{"audit", "-file", dest}, &audit, &auditErr); code != 0 {
		t.Fatal("imported layer does not compile:", auditErr.String())
	}
	for _, args := range [][]string{nil, {"-action", "bad", input}, {"-existing", "bad", input}, {input, input}} {
		if code := run(args...); code != 2 {
			t.Fatal(args, code)
		}
	}
	if code := run(filepath.Join(dir, "absent")); code != 1 {
		t.Fatal(code)
	}
	if err := os.WriteFile(input, []byte("[[rules"), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if code := run("-o", dest, input); code != 1 {
		t.Fatal(code)
	}
	after, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("failed import changed output", err)
	}
}
