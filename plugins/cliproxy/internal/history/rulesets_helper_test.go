package history

import (
	"os"
	"sync"
	"testing"

	"github.com/andreeyka/llm-guard/console/policyctl/policyctltest"
	"gopkg.in/yaml.v3"
)

var (
	ruleSetsOnce sync.Once
	ruleSetsYAML string
	ruleSetsErr  error
)

// ruleSets is the rulesets section of the test configurations: the
// engine's reference catalog as local rule-sets.
func ruleSets(t testing.TB) string {
	t.Helper()
	ruleSetsOnce.Do(func() {
		dir, err := os.MkdirTemp("", "cliproxy-rulesets-")
		if err != nil {
			ruleSetsErr = err
			return
		}
		subs, err := policyctltest.WriteBuiltin(dir)
		if err != nil {
			ruleSetsErr = err
			return
		}
		out, err := yaml.Marshal(map[string]any{"rulesets": subs})
		ruleSetsYAML, ruleSetsErr = string(out), err
	})
	if ruleSetsErr != nil {
		t.Fatal(ruleSetsErr)
	}
	return ruleSetsYAML
}
