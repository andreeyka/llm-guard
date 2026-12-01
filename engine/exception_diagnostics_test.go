package engine_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine"
)

func TestIgnoreExceptionsDiagnosticsDoNotRevealEntries(t *testing.T) {
	for _, tc := range []struct{ entry, field string }{
		{"{tk-secret}", "exceptions[0]"},
		{"{tk-secret: note}", "exceptions[0]"},
		{"{value: {tk-secret: note}}", "exceptions[0].value"},
		{"{value: tk-secret, types: [tk-secret]}", "exceptions[0].types[0]"},
		{"{pattern: '[tk-secret'}", "exceptions[0].pattern"},
		{"{value: tk-secret, pattern: tk-secret}", "exceptions[0]"},
		{"tk-secret", "exceptions[0]"},
	} {
		entry := tc.entry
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
			if fault.Diagnostics[0].Field != tc.field {
				t.Errorf("entry=%q: field=%q, want %q", entry, fault.Diagnostics[0].Field, tc.field)
			}
		}
	}
}
