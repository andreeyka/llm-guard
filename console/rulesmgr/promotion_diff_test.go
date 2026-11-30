package rulesmgr

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPromotionDiffGitApply(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is unavailable")
	}
	for _, tc := range []struct {
		name, target  string
		before, after []byte
	}{
		{"new", "from-console.yaml", nil, []byte("version: 2\nrules: []\n")},
		{"new empty", "empty.yaml", nil, []byte{}},
		{"existing empty", "empty.yaml", []byte{}, []byte("rules: []\n")},
		{"empty result", "old.yaml", []byte("rules: []\n"), []byte{}},
		{"space and unicode", "new team 日本語.yaml", []byte("old\n"), []byte("new\n")},
		{"quote and tab", "new\t\"team\".yaml", []byte("old\n"), []byte("new\n")},
		{"merged changes", "local.yaml", []byte("one\nsame\ntwo\n"), []byte("first\nextra\nsame\nlast\n")},
		{"unterminated old", "local.yaml", []byte("rules: []"), []byte("rules:\n  - id: local\n")},
		{"unterminated result", "local.yaml", []byte("rules: []\n"), []byte("rules: []")},
		{"unterminated context", "local.yaml", []byte("# before\r\nrules: []"), []byte("# after\r\nrules: []")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if runtime.GOOS == "windows" && strings.Contains(tc.target, "\"") {
				t.Skip("Windows disallows quotes in filenames")
			}
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "rules.d"), 0755); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "rules.d", tc.target)
			if tc.before != nil {
				if err := os.WriteFile(path, tc.before, 0644); err != nil {
					t.Fatal(err)
				}
			}
			patch := promotionDiff(tc.target, tc.before, tc.after)
			cmd := exec.Command(git, "apply", "--whitespace=nowarn", "-")
			cmd.Dir = dir
			cmd.Stdin = strings.NewReader(patch)
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git apply: %v\n%s\n%s", err, output, patch)
			}
			got, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(got, tc.after) {
				t.Fatalf("patched file = %q, %v; want %q", got, err, tc.after)
			}
		})
	}
}

func TestPromotionDiffDistantChanges(t *testing.T) {
	var file strings.Builder
	for i := range 10000 {
		fmt.Fprintf(&file, "# rule %d\n", i)
	}
	before := file.String()
	after := strings.Replace(before, "# rule 100\n", "line one\nline two\n", 1)
	after = strings.Replace(after, "# rule 9800\n", "last line\n", 1)
	patch := promotionDiff("local.yaml", []byte(before), []byte(after))
	for _, want := range []string{"@@ -98,7 +98,8 @@", "@@ -9798,7 +9799,7 @@", "-# rule 100\n+line one\n+line two\n", "-# rule 9800\n+last line\n"} {
		if !strings.Contains(patch, want) {
			t.Errorf("patch of %d bytes misses %q", len(patch), want)
		}
	}
	if len(patch) > 512 {
		t.Errorf("patch with two small changes contains %d bytes", len(patch))
	}
	if got := promotionDiff("local.yaml", []byte(before), []byte(before)); got != "" {
		t.Error("unchanged file produced a patch")
	}
}
