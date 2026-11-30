package engine

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestBenchScriptFailsWithoutMeasurements runs the comparison of
// scripts/bench-masking.sh on prepared benchmark lines: a slowdown is exit
// 1, and anything that was not measured on both sides is exit 2, never a
// pass.
func TestBenchScriptFailsWithoutMeasurements(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not available")
	}
	script, err := filepath.Abs("../scripts/bench-masking.sh")
	if err != nil {
		t.Fatal(err)
	}
	line := func(side, name, cpu string) string {
		return side + " BenchmarkMaskingCorpus/core/" + name + "-4 3 40000000 ns/op 2.60 MB/s " + cpu + " 2500000 B/op 13000 allocs/op\n"
	}
	ok := line("base", "code/100KiB", "40000000 cpu-ns/op") + line("head", "code/100KiB", "21000000 cpu-ns/op")
	for _, tc := range []struct {
		name, raw string
		want      int
	}{
		{"measured and faster", ok, 0},
		{"slower", ok + line("base", "logs/100KiB", "40000000 cpu-ns/op") + line("head", "logs/100KiB", "50000000 cpu-ns/op"), 1},
		{"nothing matched", "", 2},
		{"no cpu metric", line("base", "code/100KiB", "") + line("head", "code/100KiB", ""), 2},
		{"zero cpu metric", line("base", "code/100KiB", "0 cpu-ns/op") + line("head", "code/100KiB", "0 cpu-ns/op"), 2},
		{"one side only", ok + line("base", "logs/100KiB", "40000000 cpu-ns/op"), 2},
		{"metric lost on one line", ok + line("base", "logs/100KiB", "40000000 cpu-ns/op") + line("head", "logs/100KiB", ""), 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := filepath.Join(t.TempDir(), "raw.txt")
			if err := os.WriteFile(raw, []byte(tc.raw), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(bash, script)
			cmd.Env = append(os.Environ(), "BENCH_RAW="+raw)
			out, err := cmd.CombinedOutput()
			code := 0
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				code = exit.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if code != tc.want {
				t.Fatalf("exit %d, want %d:\n%s", code, tc.want, strings.TrimSpace(string(out)))
			}
		})
	}
}
