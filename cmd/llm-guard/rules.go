package main

import (
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/andreeyka/llm-guard/console/rulebundle"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine/catalog"
	"github.com/andreeyka/llm-guard/engine/domain"
	"llm-guard/internal/config"
	"llm-guard/internal/gitleaks"
)

const rulesUsage = `usage: llm-guard rules check [-config config.yaml | -dir rules.d] [-endpoints endpoints.d]

       llm-guard rules check [-public-key key.pub | -insecure-unsigned] bundle.yaml
       llm-guard rules bundle -name name -version version -o bundle.yaml layer.yaml [...]
       llm-guard rules keygen -o key
       llm-guard rules sign -key key bundle.yaml
       llm-guard rules import-gitleaks [-prefix gl_] [-action observe] [-existing skip|override|all] [-o file.yaml] gitleaks.toml

Loads the built-in rules, the project rules files and the endpoint files the
way the server does, runs the examples declared in the rules and reports the
result. Nothing is written. The exit status is 1 when the server would refuse
the files.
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
	if flags.NArg() != 1 || domain.RuleAction(*action).Validate() != nil ||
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
	base, err := catalog.Load()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	result, err := gitleaks.Convert(data, base, *prefix, domain.RuleAction(*action), *existing)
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
