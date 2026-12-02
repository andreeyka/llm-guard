package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine"
)

func TestRulesAudit(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	run := func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := rulesCommand(append([]string{"audit"}, args...), &out, &errOut)
		return code, out.String(), errOut.String()
	}
	empty := t.TempDir()

	// The built-ins with an empty project directory: a readable report.
	code, out, errOut := run("-dir", empty)
	if code != 0 || !strings.Contains(out, "rules: ") || !strings.Contains(out, "dead rules (") || !strings.Contains(out, "conflicts (") {
		t.Fatal(code, out, errOut)
	}

	// A YAML rule-set (format: 1) applied over the built-ins, reported as JSON.
	rsFile := write("extra.yaml", `format: 1
id: tickets
name: Tickets
version: 1.0.0
rules:
  - id: ticket_ref
    title: Ticket reference
    group: tickets
    category: PII
    action: enforce
    pattern: 'TCK-[0-9]{6}'
    layout:
      value: '$match'
      parts:
        - hide: {capture: '$value', type: asset_id}
    examples:
      match: ["see TCK-123456"]
  - id: ticket_copy
    category: PII
    action: enforce
    tier: generic
    pattern: 'TCK-[0-9]{6}'
    layout:
      value: '$match'
      parts:
        - hide: {capture: '$value', type: asset_id}
`)
	code, out, errOut = run("-dir", empty, "-file", rsFile, "-json", "-probe", "ticket TCK-654321")
	var report engine.AuditReport
	if code != 0 || json.Unmarshal([]byte(out), &report) != nil {
		t.Fatal(code, out, errOut)
	}
	// ticket_copy is the generic fallback of ticket_ref: expected, not dead.
	fallback := false
	for _, f := range report.Fallbacks {
		fallback = fallback || f.RuleID == "ticket_copy" && f.ShadowedBy == "ticket_ref"
	}
	for _, d := range report.DeadRules {
		fallback = fallback && d.RuleID != "ticket_copy"
	}
	duplicate := false
	for _, c := range report.Conflicts {
		duplicate = duplicate || c.Kind == engine.ConflictDuplicatePattern && c.Critical && strings.Join(c.Rules, ",") == "ticket_copy,ticket_ref"
	}
	if !fallback || !duplicate || !report.HasCritical() || report.Summary.FallbackCount == 0 {
		t.Fatalf("report: dead %+v fallbacks %+v conflicts %+v", report.DeadRules, report.Fallbacks, report.Conflicts)
	}
	if code, _, _ := run("-dir", empty, "-file", rsFile, "-strict"); code != 1 {
		t.Fatalf("strict audit with a critical problem exited %d", code)
	}

	// The same file on its own, without the built-ins.
	code, out, errOut = run("-dir", empty, "-file", rsFile, "-no-builtins", "-json")
	if code != 0 || json.Unmarshal([]byte(out), &report) != nil || report.TotalRules != 2 {
		t.Fatal(code, report.TotalRules, errOut)
	}

	// Broken input: an unknown wordlist, an unsupported file, a missing directory.
	bad := write("bad.yaml", "version: 4\nrules:\n  - {id: email, override: true, stopwords: [$missing]}\n")
	if code, _, errOut := run("-dir", empty, "-file", bad); code != 1 || !strings.Contains(errOut, "wordlist") {
		t.Fatal(code, errOut)
	}
	if code, _, _ := run("-file", write("rules.txt", "x")); code != 2 {
		t.Fatal(code)
	}
	if code, _, _ := run("-dir", filepath.Join(dir, "missing")); code != 2 {
		t.Fatal(code)
	}
}
