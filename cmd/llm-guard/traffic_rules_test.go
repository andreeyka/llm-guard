package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/andreeyka/llm-guard/engine"
)

type dummyKeyProvider struct{}

func (dummyKeyProvider) Current(context.Context, engine.Scope) (engine.KeyMaterial, error) {
	return engine.KeyMaterial{ID: "dummy", Bytes: make([]byte, 32)}, nil
}

func TestTrafficRules(t *testing.T) {
	const name = "traffic.yaml"
	source, err := os.ReadFile(filepath.Join("..", "..", "rules.d", name))
	if err != nil {
		t.Fatal(err)
	}
	spec := engine.PolicySpec{
		Budget: engine.DefaultBudget(),
		Layers: []engine.Layer{{Name: name, YAML: source}},
	}
	policy, err := engine.Compile(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := engine.New(policy, engine.Options{}, engine.Dependencies{Keys: dummyKeyProvider{}})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		text string
		want []string
	}{
		{"git.example.ru, WIKI.EXAMPLE.RU, пример.рф, пример.рус, mirror.su, portal.xn--p1ai.", []string{
			"git.example.ru", "WIKI.EXAMPLE.RU", "пример.рф", "пример.рус", "mirror.su", "portal.xn--p1ai",
		}},
		{"https://git.example.ru", []string{"git.example.ru"}},
		{"support@git.example.ru", []string{"git.example.ru"}},
		{"https://claude.ai", nil},
		{"https://CLAUDE.AI.", nil},
		{"https://claude.ai:8443", []string{"8443"}},
		{"claude.ai:8443", []string{"8443"}},
		{"https://claude.ai?token=SecretExample123", []string{"SecretExample123"}},
		{"https://ada:pass@claude.ai", []string{"ada", "pass"}},
		{"ada@claude.ai", []string{"ada"}},
		{"https://claude.ai.example.net", []string{"claude.ai.example.net"}},
		{"https://claude.ai@git.example.ru", []string{"claude.ai", "git.example.ru"}},
		{"CLAUDE.md AGENTS.md SKILL.md json.py review.findings.map args.map UBF8T346G9.Office claude.ai git.example.ru.example", nil},
		{"react@18 @media @types/node @user @human @reviewer @name", nil},
		{"ada@node", []string{"ada", "node"}},
	} {
		t.Run(tc.text, func(t *testing.T) {
			result := guard.Evaluate(t.Context(), nil, engine.EvaluationRequest{
				Kind: engine.EvaluateExamples,
				Examples: &engine.ExamplesRequest{Cases: []engine.ExampleCase{{
					WantMatch: len(tc.want) > 0,
					Sample:    &engine.FieldSample{Text: tc.text},
				}}},
			})
			if !result.Accepted || len(result.Examples) != 1 {
				t.Fatalf("evaluation failed: %+v", result.Fault)
			}
			var got []string
			for _, finding := range result.Examples[0].Findings {
				if finding.Decoded == nil {
					t.Fatalf("missing decoded span for %s", finding.RuleID)
				}
				original := tc.text[finding.Decoded.Start:finding.Decoded.End]
				got = append(got, original)
				if finding.Observed {
					t.Errorf("%s only observed %q", finding.RuleID, original)
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("findings = %q, want %q", got, tc.want)
			}
		})
	}
}
