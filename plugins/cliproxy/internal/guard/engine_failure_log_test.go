package guard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/console/policyctl/policyctltest"
	"github.com/andreeyka/llm-guard/console/ruleset"
	"github.com/andreeyka/llm-guard/engine"
	"gopkg.in/yaml.v3"
)

func TestEngineFailureLogsReason(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(previous)
	for _, reconfigure := range []bool{false, true} {
		t.Run(fmt.Sprintf("reconfigure=%t", reconfigure), func(t *testing.T) {
			p := New(Options{})
			t.Cleanup(func() { p.Shutdown() })
			if reconfigure {
				initialDir := t.TempDir()
				if err := os.Chmod(initialDir, 0700); err != nil {
					t.Fatal(err)
				}
				_, err := p.register(t.Context(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + initialDir + "\n" + referenceRuleSets(t))})
				if err != nil || !p.runtime().ready() {
					t.Fatalf("initial registration: %v; status %+v; logs %s", err, p.Status(), logs.String())
				}
			}
			previousRuntime := p.runtime()
			dir := t.TempDir()
			if err := os.Chmod(dir, 0775); err != nil {
				t.Fatal(err)
			}
			logs.Reset()
			_, err := p.register(t.Context(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + dir + "\n" + referenceRuleSets(t))})
			if err != nil {
				t.Fatal(err)
			}
			got := logs.String()
			if strings.Count(got, `"msg":"engine unavailable"`) != 1 || !strings.Contains(got, `"fault":"engine_unavailable"`) || !strings.Contains(got, "chmod 700") {
				t.Fatalf("expected one actionable engine failure: %s", got)
			}
			if reconfigure && p.runtime() != previousRuntime {
				t.Fatal("rejected candidate replaced ready runtime")
			}
			if !reconfigure && p.runtime().ready() {
				t.Fatal("invalid directory accepted")
			}
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			logs.Reset()
			_, err = p.register(t.Context(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + dir + "\n" + referenceRuleSets(t))})
			if err != nil || !p.runtime().ready() {
				t.Fatalf("repaired registration: %v", err)
			}
			if strings.Contains(logs.String(), "engine unavailable") {
				t.Fatalf("successful build logged failure: %s", logs.String())
			}
		})
	}
}

func TestEngineFailureLogOmitsRuleValues(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(previous)
	for _, failure := range []error{
		&engine.Fault{Code: "invalid_policy", Diagnostics: []engine.Diagnostic{{Message: "private-rule-value"}}},
		errors.New("rules: private-rule-value"),
		errors.New("rule history: private-rule-value"),
	} {
		p := New(Options{Factory: func(context.Context, Config, Resources) (Engine, error) { return nil, failure }})
		logs.Reset()
		_, err := p.register(t.Context(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + t.TempDir())})
		p.Shutdown()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(logs.String(), `"msg":"engine unavailable"`) != 1 || strings.Contains(logs.String(), "private-rule-value") {
			t.Fatalf("unsafe or missing failure log: %s", logs.String())
		}
	}
}

func TestEngineFailureLogNamesBrokenLayer(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	broken := policyctltest.RuleSet(t, "x", "version: 3\nrules:\n  - {id: local_foo, category: PII, action: enforce, pattern: 'private-rule-value[', layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}}\n")
	sets, err := yaml.Marshal(map[string]any{"rulesets": []ruleset.Subscription{broken}})
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(previous)
	p := New(Options{})
	defer p.Shutdown()
	if _, err := p.register(t.Context(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + dir + "\n" + string(sets))}); err != nil {
		t.Fatal(err)
	}
	if p.runtime().ready() {
		t.Fatal("broken rule-set accepted")
	}
	got := logs.String()
	if !strings.Contains(got, `"layer":"x@1.0.0.yaml"`) || strings.Contains(got, "private-rule-value") {
		t.Fatalf("missing layer or leaked rule contents: %s", got)
	}
}

func TestEngineFailsClosedWithoutRuleSets(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	p := New(Options{})
	defer p.Shutdown()
	if _, err := p.register(t.Context(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + dir + "\n")}); err != nil {
		t.Fatal(err)
	}
	if p.runtime().ready() {
		t.Fatal("a plugin without rule-sets became ready")
	}
}
