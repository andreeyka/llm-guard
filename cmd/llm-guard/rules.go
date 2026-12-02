package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/andreeyka/llm-guard/console/policyctl"
	"github.com/andreeyka/llm-guard/console/ruleset"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/engine/rules"
	"llm-guard/internal/gitleaks"
)

const rulesUsage = `usage: llm-guard rules audit [-file rules.yaml ...] [-dir dir] [-no-builtins] [-all-enabled] [-probe text ...] [-cost] [-json] [-strict]
       llm-guard rules import-gitleaks [-prefix gl_] [-action observe] [-existing skip|override|all] [-o file.yaml] gitleaks.toml

Rule-set authoring tools. The proxy itself loads rules only from YAML rule-set
subscriptions (see llm-guard rulesets) and console custom rules.

"rules audit" compiles a catalog and reports how its rules interact: dead
and shadowed rules, overlapping matches of different types or categories,
duplicate patterns, examples that fail in the full catalog, missing metadata
and, with -cost, what each rule costs. With -strict the exit status is 1 when
the audit finds a critical problem. Rule-set YAML files (format: 1) are read
the way the server reads them (wordlists, rules and exceptions); plain v2/v3
rule files and directories are also accepted. The files are applied over the
engine's reference catalog unless -no-builtins audits them alone.
-dir adds every YAML layer of a directory before the files.
`

// rulesCommand runs "llm-guard rules ..." and returns the exit status.
func rulesCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "import-gitleaks":
			return importGitleaks(args[1:], stdout, stderr)
		case "audit":
			return auditRules(args[1:], stdout, stderr)
		}
	}
	fmt.Fprint(stderr, rulesUsage)
	return 2
}

func importGitleaks(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("rules import-gitleaks", flag.ContinueOnError)
	flags.SetOutput(stderr)
	prefix := flags.String("prefix", "gl_", "префикс идентификаторов")
	action := flags.String("action", "observe", "режим правил: observe, enforce, disabled")
	existing := flags.String("existing", "skip", "совпадения со встроенными: skip, override, all")
	output := flags.String("o", "", "выходной файл YAML (по умолчанию stdout)")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 1 || rules.RuleAction(*action).Validate() != nil ||
		(*existing != "skip" && *existing != "override" && *existing != "all") {
		fmt.Fprint(stderr, rulesUsage)
		return 2
	}
	input := flags.Arg(0)
	data, err := os.ReadFile(input)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	base, err := rules.Load()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	result, err := gitleaks.Convert(data, base, *prefix, rules.RuleAction(*action), *existing)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	summary := result.Summary()
	header := fmt.Sprintf("# Источник: %q\n# SHA256: %x\n# Дата (UTC): %s\n", filepath.Base(input), sha256.Sum256(data), time.Now().UTC().Format(time.DateOnly))
	header += "# " + strings.ReplaceAll(strings.TrimSuffix(summary, "\n"), "\n", "\n# ") + "\n"
	layer := append([]byte(header), result.Layer...)
	if *output == "" || *output == "-" {
		_, err = stdout.Write(layer)
	} else {
		err = writeRulesOutput(*output, layer)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprint(stderr, summary)
	return 0
}

// Rename a complete layer so a running watcher never sees half a document.
func writeRulesOutput(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".rules-output-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

// listFlag collects a repeatable flag.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ", ") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// auditRules runs "llm-guard rules audit" and returns the exit status.
func auditRules(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("rules audit", flag.ContinueOnError)
	flags.SetOutput(stderr)
	dir := flags.String("dir", "", "directory of YAML rule layers applied before the files")
	var files, probes listFlag
	flags.Var(&files, "file", "YAML rules or rule-set file/directory to apply after -dir (repeatable)")
	flags.Var(&probes, "probe", "extra text to audit the rules on (repeatable)")
	noBuiltins := flags.Bool("no-builtins", false, "audit the files on their own, without the built-in rules")
	allEnabled := flags.Bool("all-enabled", false, "audit disabled rules as if enforced")
	cost := flags.Bool("cost", false, "measure what each rule costs on a synthetic corpus")
	asJSON := flags.Bool("json", false, "print the report as JSON")
	strict := flags.Bool("strict", false, "exit 1 when the audit finds a critical problem")
	if flags.Parse(args) != nil {
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprint(stderr, rulesUsage)
		return 2
	}
	layers, err := auditLayers(*dir, files)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	spec := engine.PolicySpec{Budget: engine.DefaultBudget(), Layers: layers}
	if *noBuiltins {
		// The files are the whole catalog, as rule-sets are on the server.
		if len(layers) == 0 {
			fmt.Fprintln(stderr, "error: -no-builtins needs -dir or -file")
			return 2
		}
		spec.Builtins = policyctl.EmptyBuiltins()
	}
	ctx := context.Background()
	pol, err := engine.Compile(ctx, spec)
	if err != nil {
		fmt.Fprintln(stderr, "error:", describeFault(err))
		return 1
	}
	report, err := engine.AuditCatalog(ctx, pol, engine.AuditOptions{IncludeDisabled: *allEnabled, ExtraProbes: probes, RunCostBench: *cost})
	if err != nil {
		fmt.Fprintln(stderr, "error:", describeFault(err))
		return 1
	}
	if *noBuiltins {
		policyctl.FilterAudit(&report)
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	} else {
		printAudit(stdout, report)
	}
	if *strict && report.HasCritical() {
		return 1
	}
	return 0
}

// auditLayers reads the layers in the order given: the directory (only when
// -dir names one), then each file (or directory). Rule-set YAML documents
// (format: 1) are rendered the way the server loads them.
func auditLayers(dir string, files []string) ([]engine.Layer, error) {
	var layers []engine.Layer
	if dir != "" {
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			return nil, fmt.Errorf("rules directory %s: %w", dir, os.ErrNotExist)
		}
		read, err := rules.ReadLayers(os.DirFS(dir))
		if err != nil {
			return nil, err
		}
		for _, f := range read {
			layer, err := layerFromBytes(f.Name, f.Data)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", f.Name, err)
			}
			layers = append(layers, layer)
		}
	}
	for _, path := range files {
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		if info.IsDir() {
			a, _, err := ruleset.LoadPath(defaultIDFromPath(path), path)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			y, err := ruleset.ToEngineLayerYAML(a)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			layers = append(layers, engine.Layer{Name: ruleset.LayerName(a), YAML: y})
			continue
		}
		switch ext := strings.ToLower(filepath.Ext(path)); ext {
		case ".yaml", ".yml":
			data, err := os.ReadFile(path)
			if err != nil {
				return nil, err
			}
			layer, err := layerFromBytes(filepath.Base(path), data)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			layers = append(layers, layer)
		default:
			return nil, fmt.Errorf("%s: expected a .yaml or .yml rules file (or directory)", path)
		}
	}
	if n := len(layers); n > 1 {
		// The console layer must come last; a file named like it is applied
		// in the order given only when it is the last.
		for i, l := range layers[:n-1] {
			if l.Name == rules.ConsoleFile {
				return nil, fmt.Errorf("layer %d: %s must be the last layer", i, rules.ConsoleFile)
			}
		}
	}
	return layers, nil
}

func layerFromBytes(name string, data []byte) (engine.Layer, error) {
	if a, err := ruleset.Decode(data); err == nil {
		y, err := ruleset.ToEngineLayerYAML(a)
		if err != nil {
			return engine.Layer{}, err
		}
		return engine.Layer{Name: ruleset.LayerName(a), YAML: y}, nil
	}
	return engine.Layer{Name: name, YAML: data}, nil
}

func defaultIDFromPath(path string) string {
	base := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	base = strings.ToLower(strings.ReplaceAll(base, "_", "-"))
	if ruleset.ValidID(base) {
		return base
	}
	return "local-rules"
}

// describeFault renders a compile fault with its diagnostics.
func describeFault(err error) string {
	var fault *engine.Fault
	if !errors.As(err, &fault) || len(fault.Diagnostics) == 0 {
		return err.Error()
	}
	var parts []string
	for _, d := range fault.Diagnostics {
		line := d.Message
		for _, kv := range [][2]string{{"file", d.File}, {"rule", d.Rule}, {"field", d.Field}, {"detail", d.Detail}} {
			if kv[1] != "" {
				line += fmt.Sprintf(" (%s %s)", kv[0], kv[1])
			}
		}
		parts = append(parts, line)
	}
	return strings.Join(parts, "; ")
}

// printAudit writes the human-readable report.
func printAudit(w io.Writer, r engine.AuditReport) {
	fmt.Fprintf(w, "rules: %d total, %d enforce, %d observe, %d disabled; %d audited over %d texts\n",
		r.TotalRules, r.EnforceRules, r.ObserveRules, r.DisabledRules, r.Audited, r.Probes)
	fmt.Fprintf(w, "critical: %d, warnings: %d\n", r.Summary.CriticalCount, r.Summary.WarningCount)
	section := func(title string, n int) bool {
		fmt.Fprintf(w, "\n%s (%d)\n", title, n)
		return n > 0
	}
	if section("dead rules", len(r.DeadRules)) {
		for _, d := range r.DeadRules {
			line := fmt.Sprintf("  %-36s %s", d.RuleID, d.Reason)
			if len(d.ShadowedBy) > 0 {
				line += " (by " + strings.Join(d.ShadowedBy, ", ") + ")"
			}
			fmt.Fprintln(w, line)
		}
	}
	if section("example failures", len(r.ExampleFailures)) {
		for _, f := range r.ExampleFailures {
			want := "skip"
			if f.WantMatch {
				want = "match"
			}
			got := "nothing"
			if len(f.GotRules) > 0 {
				got = strings.Join(f.GotRules, ", ")
			}
			fmt.Fprintf(w, "  %-36s %s %q: full catalog found %s\n", f.RuleID, want, f.Example, got)
		}
	}
	if section("conflicts", len(r.Conflicts)) {
		for _, c := range r.Conflicts {
			mark := " "
			if c.Critical {
				mark = "!"
			}
			fmt.Fprintf(w, " %s%-18s %s ×%d: %s\n", mark, c.Kind, strings.Join(c.Rules, " ↔ "), c.Count, c.Detail)
			if c.Sample != "" {
				fmt.Fprintf(w, "      sample %q\n", c.Sample)
			}
		}
	}
	if section("shadowed", len(r.Shadowed)) {
		for _, s := range r.Shadowed {
			var notes []string
			if !s.SameType {
				notes = append(notes, "other type")
			}
			if !s.SameCategory {
				notes = append(notes, "other category")
			}
			if s.Observe {
				notes = append(notes, "observe rule, covered")
			}
			note := ""
			if len(notes) > 0 {
				note = " [" + strings.Join(notes, ", ") + "]"
			}
			fmt.Fprintf(w, "  %-36s lost to %s ×%d%s\n      sample %q\n", s.RuleID, s.ShadowedBy, s.Count, note, s.Sample)
		}
	}
	if section("missing metadata", len(r.MissingMetadata)) {
		counts := map[string]int{}
		for _, m := range r.MissingMetadata {
			for _, field := range m.Missing {
				counts[field]++
			}
		}
		fmt.Fprintf(w, "  without examples %d, without group %d, without title %d (-json lists the rules)\n",
			counts["examples"], counts["group"], counts["title"])
	}
	if len(r.Costs) > 0 {
		fmt.Fprintf(w, "\ncosts (most expensive %d of %d)\n", min(15, len(r.Costs)), len(r.Costs))
		for _, c := range r.Costs[:min(15, len(r.Costs))] {
			fmt.Fprintf(w, "  %-36s %10.0f ns/KiB %6d findings\n", c.RuleID, c.NSPerKiB, c.Candidates)
		}
	}
}
