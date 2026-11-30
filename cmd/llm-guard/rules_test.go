package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/console/rulesmgr"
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
	if _, err := rulesmgr.Check(layerDir, false, "", true); err != nil {
		t.Fatal(err)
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

func TestBundleSignCheck(t *testing.T) {
	dir := t.TempDir()
	layer := filepath.Join(dir, "a.yaml")
	if err := os.WriteFile(layer, []byte("version: 2\nrules: [{id: email, override: true, action: observe}]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	bundle, key := filepath.Join(dir, "team.yaml"), filepath.Join(dir, "signing.key")
	var out, stderr bytes.Buffer
	run := func(want int, args ...string) {
		t.Helper()
		out.Reset()
		stderr.Reset()
		if got := rulesCommand(args, &out, &stderr); got != want {
			t.Fatalf("%v: %d, want %d (%s)", args, got, want, stderr.String())
		}
	}
	run(0, "bundle", "-name", "team", "-version", "1", "-o", bundle, layer)
	run(0, "check", "-insecure-unsigned", bundle)
	run(0, "keygen", "-o", key)
	run(1, "keygen", "-o", key)
	st, err := os.Stat(key)
	if err != nil || st.Mode().Perm()&0077 != 0 {
		t.Fatal(st, err)
	}
	run(1, "check", "-public-key", key+".pub", bundle)
	run(0, "sign", "-key", key, bundle)
	run(0, "check", "-public-key", key+".pub", bundle)
	if !strings.Contains(out.String(), "team@1") {
		t.Fatal(out.String())
	}
	data, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundle, append(data, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	run(1, "check", "-public-key", key+".pub", bundle)
}

func TestRulesCheckConfiguredBundle(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(t.TempDir(), "team.yaml")
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(configPath, []byte(fmt.Sprintf("rules:\n  extra_dir: %q\n  remote: {source: %q, insecure_unsigned: true}\n", dir, source)), 0600); err != nil {
		t.Fatal(err)
	}
	data := []byte("bundle: 1\nname: team\nversion: one\nfiles:\n  - name: data.yaml\n    content: |\n      version: 2\n      rules: [{id: email, override: true, wrong_field: 1}]\n")
	if err := os.WriteFile(source, data, 0600); err != nil {
		t.Fatal(err)
	}
	var out, report bytes.Buffer
	if n := rulesCommand([]string{"check", "-config", configPath}, &out, &report); n != 1 || !strings.Contains(report.String(), "wrong_field") {
		t.Fatal(n, out.String(), report.String())
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal(files, err)
	}
}
