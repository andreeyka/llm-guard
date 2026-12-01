package engine_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine"
)

func TestIgnoreExceptionsDiagnosticsDoNotRevealEntries(t *testing.T) {
	for _, entry := range []string{
		"{tk-secret}", "{tk-secret: note}", "{value: {tk-secret: note}}",
		"{value: tk-secret, types: [tk-secret]}", "{pattern: '[tk-secret'}",
		"{value: tk-secret, pattern: tk-secret}", "tk-secret",
	} {
		for _, ignore := range []bool{false, true} {
			spec := ignoreExceptionsSpec()
			spec.IgnoreExceptions = ignore
			spec.Layers[0].YAML = []byte("version: 2\nexceptions:\n  - " + entry + "\n")
			_, err := engine.Compile(bg, spec)
			var fault *engine.Fault
			if !errors.As(err, &fault) || len(fault.Diagnostics) != 1 {
				t.Fatalf("entry=%q ignore=%v: expected one diagnostic, got %v", entry, ignore, err)
			}
			data, marshalErr := json.Marshal(fault.Diagnostics)
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			if strings.Contains(string(data), "tk-secret") || strings.Contains(err.Error(), "tk-secret") {
				t.Errorf("entry=%q ignore=%v: leaked diagnostic %s, error %v", entry, ignore, data, err)
			}
			if fault.Diagnostics[0].Field != "exceptions[0]" {
				t.Errorf("entry=%q: field=%q, want exceptions[0]", entry, fault.Diagnostics[0].Field)
			}
		}
	}
}
