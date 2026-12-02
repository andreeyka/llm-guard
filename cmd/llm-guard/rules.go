package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing/fstest"
	"time"

	"github.com/andreeyka/llm-guard/console/rulebundle"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/engine/rules"
	"llm-guard/internal/config"
	"llm-guard/internal/gitleaks"
)

const rulesUsage = `usage: llm-guard rules check [-config config.yaml | -dir rules.d] [-endpoints endpoints.d]

       llm-guard rules check [-public-key key.pub | -insecure-unsigned] bundle.yaml
       llm-guard rules bundle -name name -version version -o bundle.yaml layer.yaml [...]
       llm-guard rules keygen -o key
       llm-guard rules sign -key key bundle.yaml
       llm-guard rules import-gitleaks [-prefix gl_] [-action observe] [-existing skip|override|all] [-o file.yaml] gitleaks.toml
       llm-guard rules audit [-dir rules.d] [-file rules.yaml|rules.lgr ...] [-no-builtins] [-all-enabled] [-probe text ...] [-cost] [-json] [-strict]

Loads the built-in rules, the project rules files and the endpoint files the
way the server does, runs the examples declared in the rules and reports the
result. Nothing is written. The exit status is 1 when the server would refuse
the files.

"rules audit" compiles the catalog and reports how its rules interact: dead
and shadowed rules, overlapping matches of different types or categories,
duplicate patterns, examples that fail in the full catalog, missing metadata
and, with -cost, what each rule costs. With -strict the exit status is 1 when
the audit finds a critical problem.
`

// rulesCommand runs "llm-guard rules ..." and returns the exit status.
func rulesCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "import-gitleaks":
			return importGitleaks(args[1:], stdout, stderr)
		case "bundle":
			return buildBundle(args[1:], stderr)
		case "keygen":
			return generateBundleKey(args[1:], stderr)
		case "sign":
			return signBundle(args[1:], stderr)
		case "audit":
			return auditRules(args[1:], stdout, stderr)
		}
	}
	if len(args) == 0 || args[0] != "check" {
		fmt.Fprint(stderr, rulesUsage)
		return 2
	}
	flags := flag.NewFlagSet("rules check", flag.ContinueOnError)
	flags.SetOutput(stderr)
	file := flags.String("config", "", "read the rules and endpoints directories from this configuration file")
	dir := flags.String("dir", "", "project rules directory (default ./rules.d when present)")
	endpointDir := flags.String("endpoints", "", "endpoints directory (default ./endpoints.d when present)")
	key := flags.String("public-key", "", "файл открытого ключа или ed25519:BASE64")
	unsigned := flags.Bool("insecure-unsigned", false, "разрешить локальный набор без подписи")
	if flags.Parse(args[1:]) != nil {
		return 2
	}
	if flags.NArg() == 1 && *file == "" && *dir == "" && *endpointDir == "" {
		src := rulebundle.Source{Source: flags.Arg(0), PublicKey: *key, InsecureUnsigned: *unsigned}
		return checkBundle(src, stdout, stderr)
	}
	if flags.NArg() != 0 || *key != "" || *unsigned {
		fmt.Fprint(stderr, rulesUsage)
		return 2
	}
	var sources config.Config
	rulesDir, optional := "./rules.d", true
	endpoints, optionalEndpoints := "./endpoints.d", true
	if *file != "" {
		f, err := os.Open(*file)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		cfg, err := config.Read(f)
		f.Close()
		if err != nil {
			fmt.Fprintln(stderr, "config:", err)
			return 2
		}
		sources = cfg
		if cfg.Rules.ExtraDir != nil {
			rulesDir, optional = *cfg.Rules.ExtraDir, false
		}
		if cfg.Endpoints.ExtraDir != nil {
			endpoints, optionalEndpoints = *cfg.Endpoints.ExtraDir, false
		}
	}
	if *dir != "" {
		rulesDir, optional = *dir, false
	}
	if *endpointDir != "" {
		endpoints, optionalEndpoints = *endpointDir, false
	}
	// The report below says everything; the manager's own log would repeat it.
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer slog.SetDefault(previous)
	status, err := rulesmgr.CheckSources(rulesDir, optional, endpoints, optionalEndpoints, sources.Rules.Packs, sources.Rules.Remote)
	if err != nil {
		p := rulesmgr.Describe(err)
		fmt.Fprintf(stderr, "error: %s\n", p.Message)
		for _, kv := range [][2]string{{"file", p.File}, {"rule", p.Rule}, {"field", p.Field}, {"detail", p.Detail}} {
			if kv[1] != "" {
				fmt.Fprintf(stderr, "  %-6s %s\n", kv[0], kv[1])
			}
		}
		if errors.Is(err, os.ErrNotExist) {
			return 2
		}
		return 1
	}
	fmt.Fprintf(stdout, "rules directory: %s\n", rulesDir)
	for _, f := range status.Files {
		if f.Kind == "endpoints" {
			fmt.Fprintf(stdout, "  %-10s %s\n", f.Kind, f.Name)
		} else {
			fmt.Fprintf(stdout, "  %-10s %-28s %d rules\n", f.Kind, f.Name, f.Rules)
		}
	}
	for _, id := range status.Orphans {
		fmt.Fprintf(stdout, "warning: %s overrides %s, which is not in the catalog; the override waits\n", rulesmgr.RulesFile, id)
	}
	fmt.Fprintf(stdout, "ok: revision %s\n", status.Revision[:12])
	return 0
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
	dir := flags.String("dir", "", "project rules directory (default ./rules.d when present)")
	var files, probes listFlag
	flags.Var(&files, "file", "rules file to apply after the directory, .yaml or JSON .lgr (repeatable)")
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
		// The files are the whole catalog: each must be a complete rule
		// document, read the way built-in files are.
		if len(layers) == 0 {
			fmt.Fprintln(stderr, "error: -no-builtins needs -dir or -file")
			return 2
		}
		own := fstest.MapFS{}
		for i, l := range layers {
			own[fmt.Sprintf("%03d-%s.yaml", i, strings.TrimSuffix(filepath.Base(l.Name), filepath.Ext(l.Name)))] = &fstest.MapFile{Data: l.YAML}
		}
		spec.Builtins, spec.Layers = own, nil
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

// auditLayers reads the project directory and the extra files in the order
// the server applies them: the directory first, then each file.
func auditLayers(dir string, files []string) ([]engine.Layer, error) {
	var layers []engine.Layer
	optional := dir == ""
	if optional {
		dir = "./rules.d"
	}
	if info, err := os.Stat(dir); err == nil && info.IsDir() {
		read, err := rules.ReadLayers(os.DirFS(dir))
		if err != nil {
			return nil, err
		}
		for _, f := range read {
			layers = append(layers, engine.Layer{Name: f.Name, YAML: f.Data})
		}
	} else if !optional {
		return nil, fmt.Errorf("rules directory %s: %w", dir, os.ErrNotExist)
	}
	for _, path := range files {
		switch ext := strings.ToLower(filepath.Ext(path)); ext {
		case ".yaml", ".yml", ".lgr", ".json":
		default:
			return nil, fmt.Errorf("%s: expected a .yaml or .lgr rules file", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		// A .lgr rule set is the JSON form of a rules document; JSON is
		// YAML, so both load through the same strict decoder.
		layers = append(layers, engine.Layer{Name: filepath.Base(path), YAML: data})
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
