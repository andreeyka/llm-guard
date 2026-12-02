package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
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
       llm-guard rulesets keygen -o signing.seed
       llm-guard rulesets sign -key signing.seed rules.lgr
       llm-guard rulesets verify [-public-key ed25519:KEY | -insecure-unsigned] rules.lgr

list (status) shows the rule-set subscriptions of the policy in data_dir
(policy.db, seeded from the configuration on first use) and the state of
their verified cache. update checks one (or every enabled remote) rule-set
for a new signed artifact and, with -apply (the default), promotes it; a
running proxy picks promoted artifacts up on its next start or console
reload. keygen writes an Ed25519 signing seed (owner-only) and prints the
public key; sign writes rules.lgr.sig; verify checks a signature and that the
rule-set compiles in the engine.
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
	case "keygen":
		return rulesetsKeygen(args[1:], stdout, stderr)
	case "sign":
		return rulesetsSign(args[1:], stdout, stderr)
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
		subs, source = head.Policy.RuleSets, fmt.Sprintf("policy.db revision %d", head.Rev)
	}
	m, err := ruleset.NewManager(ruleset.Options{CacheDir: filepath.Join(cfg.DataDir, policyctl.RuleSetsDir)})
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	fmt.Fprintf(stdout, "rule-sets of %s\n", source)
	w := tabwriter.NewWriter(stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tENABLED\tSOURCE\tSIGNED\tVERSION\tUPDATE\tLAST CHECK\tERROR")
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
		fmt.Fprintf(w, "%s\t%t\t%s\t%t\t%s\t%s\t%s\t%s\n", s.ID, s.Enabled, src, !s.InsecureUnsigned, cmpOr(idx.Version, "-"), update, check, cmpOr(idx.LastError, "-"))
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

// rulesetsKeygen writes a signing seed and prints its public key.
func rulesetsKeygen(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("rulesets keygen", flag.ContinueOnError)
	flags.SetOutput(stderr)
	out := flags.String("o", "", "signing seed file (written owner-only, must not exist)")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *out == "" {
		fmt.Fprint(stderr, rulesetsUsage)
		return 2
	}
	if _, err := os.Stat(*out); err == nil {
		fmt.Fprintf(stderr, "error: %s exists\n", *out)
		return 1
	}
	seed, pub, err := ruleset.GenerateKeys()
	if err == nil {
		err = securefs.WriteFile(*out, []byte(seed+"\n"))
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	fmt.Fprintln(stdout, pub)
	return 0
}

// rulesetsSign signs an artifact into artifact.sig.
func rulesetsSign(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("rulesets sign", flag.ContinueOnError)
	flags.SetOutput(stderr)
	keyFile := flags.String("key", "", "signing seed file from keygen")
	if flags.Parse(args) != nil || flags.NArg() != 1 || *keyFile == "" {
		fmt.Fprint(stderr, rulesetsUsage)
		return 2
	}
	seed, err := os.ReadFile(*keyFile)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	data, err := os.ReadFile(flags.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if _, err := ruleset.Decode(data); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	sig, err := ruleset.Sign(strings.TrimSpace(string(seed)), data)
	if err == nil {
		err = os.WriteFile(flags.Arg(0)+".sig", ruleset.EncodeSignature(sig), 0o644)
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	fmt.Fprintf(stdout, "signed %s (sha256 %s)\n", flags.Arg(0), ruleset.Digest(data))
	return 0
}

// rulesetsVerify checks an artifact's signature and compiles it.
func rulesetsVerify(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("rulesets verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	pub := flags.String("public-key", "", "ed25519:BASE64 public key")
	unsigned := flags.Bool("insecure-unsigned", false, "skip the signature check")
	if flags.Parse(args) != nil || flags.NArg() != 1 || (*pub == "") == !*unsigned {
		fmt.Fprint(stderr, rulesetsUsage)
		return 2
	}
	path := flags.Arg(0)
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if !*unsigned {
		sig, err := os.ReadFile(path + ".sig")
		if err == nil {
			err = ruleset.Verify(*pub, data, sig)
		}
		if err != nil {
			fmt.Fprintln(stderr, "signature:", err)
			return 1
		}
	}
	a, err := ruleset.Decode(data)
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
