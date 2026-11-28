package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"

	"llm-guard/internal/config"
	"llm-guard/internal/rulesmgr"
)

const rulesUsage = `usage: llm-guard rules check [-config config.yaml | -dir rules.d] [-endpoints endpoints.d]

Loads the built-in rules, the project rules files and the endpoint files the
way the server does, runs the examples declared in the rules and reports the
result. Nothing is written. The exit status is 1 when the server would refuse
the files.
`

// rulesCommand runs "llm-guard rules ..." and returns the exit status.
func rulesCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "check" {
		fmt.Fprint(stderr, rulesUsage)
		return 2
	}
	flags := flag.NewFlagSet("rules check", flag.ContinueOnError)
	flags.SetOutput(stderr)
	file := flags.String("config", "", "read the rules and endpoints directories from this configuration file")
	dir := flags.String("dir", "", "project rules directory (default ./rules.d when present)")
	endpointDir := flags.String("endpoints", "", "endpoints directory (default ./endpoints.d when present)")
	if flags.Parse(args[1:]) != nil {
		return 2
	}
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
	status, err := rulesmgr.Check(rulesDir, optional, endpoints, optionalEndpoints)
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
