package store

import (
	"os/exec"
	"testing"
)

// Keep the legacy adapter in the normal test entry point until S9 provides a
// non-stub NewMemoryStore. The child imports only storetest, so no recursion.
func TestLegacyContract(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "go", "test", "-race", "-count=1", "./...")
	cmd.Dir = "testdata/legacy"
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("legacy contract: %v\n%s", err, out)
	}
}
