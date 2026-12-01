package guard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine"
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
				_, err := p.register(t.Context(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + initialDir)})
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
			_, err := p.register(t.Context(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + dir)})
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
			_, err = p.register(t.Context(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + dir)})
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
	for name, rule := range map[string]string{
		"yaml":  "rules: [private-rule-value",
		"regex": strings.Replace(localRule, "LOCALFOO[0-9]+", "private-rule-value[", 1),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(dir, "rules"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "rules", "x.yaml"), []byte(rule), 0600); err != nil {
				t.Fatal(err)
			}
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			defer slog.SetDefault(previous)
			p := New(Options{})
			defer p.Shutdown()
			_, err := p.register(t.Context(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + dir)})
			if err != nil {
				t.Fatal(err)
			}
			if p.runtime().ready() {
				t.Fatal("broken layer accepted")
			}
			got := logs.String()
			if !strings.Contains(got, `"layer":"x.yaml"`) || strings.Contains(got, "private-rule-value") {
				t.Fatalf("missing layer or leaked rule contents: %s", got)
			}
		})
	}
}
