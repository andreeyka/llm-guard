package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"text/tabwriter"
	"time"

	"github.com/andreeyka/llm-guard/console/policyctl"
	"github.com/andreeyka/llm-guard/console/policystore"
	"github.com/andreeyka/llm-guard/console/ruleset"
	"github.com/andreeyka/llm-guard/engine"
	"llm-guard/internal/config"
	"llm-guard/internal/securefs"
)

const rulesetsUsage = `usage: llm-guard rulesets list|status [-config config.yaml]
       llm-guard rulesets update [-config config.yaml] [-apply=true] [id]
       llm-guard rulesets verify <rules.yaml | dir>

list (status) shows the YAML rule-set subscriptions of the policy in data_dir
(policy.db, seeded from the configuration on first use) and the state of
their local cache. update checks one (or every enabled remote) rule-set
for a new YAML revision and, with -apply (the default), promotes it; a
running proxy picks promoted rule-sets up on its next start or console
reload. verify validates a YAML rule-set file or directory and checks that
it compiles in the engine.
`

// rulesetsCommand runs "llm-guard rulesets ..." and returns the exit status.
func rulesetsCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, rulesetsUsage)
		return 2
	}
	switch args[0] {
	case "list", "status":
		return rulesetsList(args[1:], stdout, stderr)
	case "update":
		return rulesetsUpdate(args[1:], stdout, stderr)
	case "verify":
		return rulesetsVerify(args[1:], stdout, stderr)
	}
	fmt.Fprint(stderr, rulesetsUsage)
	return 2
}

func readConfig(path string) (config.Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return config.Config{}, err
	}
	defer f.Close()
	return config.Read(f)
}

// rulesetsList prints the subscriptions of policy.db with their cache state.
func rulesetsList(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("rulesets list", flag.ContinueOnError)
	flags.SetOutput(stderr)
	file := flags.String("config", "config.yaml", "configuration file")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		fmt.Fprint(stderr, rulesetsUsage)
		return 2
	}
	cfg, err := readConfig(*file)
	if err != nil {
		fmt.Fprintln(stderr, "config:", err)
		return 2
	}
	subs := cfg.RuleSets
	source := "configuration (policy.db not created yet)"
	if _, err := os.Stat(filepath.Join(cfg.DataDir, policyctl.PolicyFile)); err == nil {
		store, err := policystore.Open(filepath.Join(cfg.DataDir, policyctl.PolicyFile))
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		head, err := store.Current(context.Background())
		store.Close()
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		subs, source = head.Policy.RuleSets, fmt.Sprintf("policy.db revision %d", head.Version)
	}
	m, err := ruleset.NewManager(ruleset.Options{CacheDir: filepath.Join(cfg.DataDir, policyctl.RuleSetsDir)})
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	fmt.Fprintf(stdout, "rule-sets of %s\n", source)
	w := tabwriter.NewWriter(stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tENABLED\tSOURCE\tVERSION\tUPDATE\tLAST CHECK\tERROR")
	for _, s := range subs {
		idx, _ := m.Status(s.ID)
		src := s.URL
		if s.Type == ruleset.SourceLocal {
			src = s.Path
		}
		update := "-"
		if idx.AvailableDigest != "" {
			update = idx.AvailableVersion + " available"
		}
		check := "-"
		if !idx.LastCheckAt.IsZero() {
			check = idx.LastCheckAt.Local().Format(time.DateTime)
		}
		fmt.Fprintf(w, "%s\t%t\t%s\t%s\t%s\t%s\t%s\n", s.ID, s.Enabled, src, cmpOr(idx.Version, "-"), update, check, cmpOr(idx.LastError, "-"))
	}
	w.Flush()
	if len(subs) == 0 {
		fmt.Fprintln(stdout, "no rule-sets: the proxy refuses to start (fail-closed)")
		return 1
	}
	return 0
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// rulesetsUpdate checks subscriptions for updates and promotes them.
func rulesetsUpdate(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("rulesets update", flag.ContinueOnError)
	flags.SetOutput(stderr)
	file := flags.String("config", "config.yaml", "configuration file")
	apply := flags.Bool("apply", true, "promote the updates found")
	if flags.Parse(args) != nil || flags.NArg() > 1 {
		fmt.Fprint(stderr, rulesetsUsage)
		return 2
	}
	cfg, err := readConfig(*file)
	if err != nil {
		fmt.Fprintln(stderr, "config:", err)
		return 2
	}
	if err := securefs.OwnerDir(cfg.DataDir); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	catalog, err := loadEndpoints(cfg)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	ctx := context.Background()
	ctl, err := openPolicy(ctx, cfg, catalog)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	defer ctl.Close()
	id := flags.Arg(0)
	list, err := ctl.CheckRuleSets(ctx, id)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	failed := false
	for _, it := range list.Items {
		st := it.Status
		if id != "" && it.Subscription.ID != id {
			continue
		}
		switch {
		case st.LastError != "":
			failed = true
			fmt.Fprintf(stdout, "%s: %s\n", st.ID, st.LastError)
		case st.AvailableDigest == "" || st.AvailableDigest == st.CurrentDigest:
			fmt.Fprintf(stdout, "%s: up to date (%s)\n", st.ID, cmpOr(st.Version, "-"))
		case !*apply:
			fmt.Fprintf(stdout, "%s: %s available (current %s)\n", st.ID, st.AvailableVersion, st.Version)
		default:
			if _, err := ctl.ApplyRuleSet(ctx, st.ID, st.AvailableDigest); err != nil {
				failed = true
				fmt.Fprintf(stdout, "%s: update to %s refused: %v\n", st.ID, st.AvailableVersion, err)
				continue
			}
			fmt.Fprintf(stdout, "%s: updated %s -> %s\n", st.ID, cmpOr(st.Version, "-"), st.AvailableVersion)
		}
	}
	if failed {
		return 1
	}
	return 0
}

// rulesetsVerify validates a YAML rule-set file or directory and compiles it
// in the engine.
func rulesetsVerify(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("rulesets verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	if flags.Parse(args) != nil || flags.NArg() != 1 {
		fmt.Fprint(stderr, rulesetsUsage)
		return 2
	}
	path := flags.Arg(0)
	a, data, err := ruleset.LoadPath(defaultIDFromPath(path), path)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	layer, err := ruleset.ToEngineLayerYAML(a)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if _, err := engine.Compile(context.Background(), engine.PolicySpec{Builtins: policyctl.EmptyBuiltins(), Budget: engine.DefaultBudget(),
		Layers: []engine.Layer{{Name: ruleset.LayerName(a), YAML: layer}}}); err != nil {
		fmt.Fprintln(stderr, "compile:", describeFault(err))
		return 1
	}
	fmt.Fprintf(stdout, "ok: %s %s, %d rules, %d groups, sha256 %s\n", a.ID, a.Version, len(a.Rules), len(a.Groups), ruleset.Digest(data))
	return 0
}
