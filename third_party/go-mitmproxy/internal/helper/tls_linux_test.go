package helper

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

func TestKeyLogFileOwnerOnly(t *testing.T) {
	// Isolate both the process-wide umask and the cached writer.
	if os.Getenv("MITMPROXY_KEYLOG_TEST_CHILD") == "1" {
		syscall.Umask(0o022)
		writer := GetTlsKeyLogWriter()
		if writer == nil {
			t.Fatal("missing TLS key log writer")
		}
		if _, err := writer.Write([]byte("test key log\n")); err != nil {
			t.Fatal(err)
		}
		return
	}
	path := filepath.Join(t.TempDir(), "keys.log")
	t.Setenv("SSLKEYLOGFILE", path)
	t.Setenv("MITMPROXY_KEYLOG_TEST_CHILD", "1")
	cmd := exec.Command(os.Args[0], "-test.run=^TestKeyLogFileOwnerOnly$")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("key log subprocess: %v\n%s", err, out)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("key log permissions = %04o, want 0600", got)
	}
}
