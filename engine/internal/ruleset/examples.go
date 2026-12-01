package ruleset

import (
	"context"
	"fmt"
	"slices"

	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/detect"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// checkExamples runs each rule that declares examples on its own.
func checkExamples(ctx context.Context, c catalog.Catalog) error {
	for _, r := range c.Rules {
		if err := ctx.Err(); err != nil {
			return err
		}
		if r.Examples == nil {
			continue
		}
		file := c.Sources[r.ID].File
		if file == "" {
			file = c.Sources[r.ID].Set + ".yaml"
		}
		if err := RunExamplesWithin(ctx, r, domain.DefaultWorkLimits(), c.Exceptions...); err != nil {
			return &catalog.LayerError{File: file, Err: err}
		}
	}
	return nil
}

// RunExamples checks the examples of one rule, run on its own and enforced,
// each within the default work limits.
func RunExamples(r catalog.Rule, exceptions ...catalog.Exception) error {
	return RunExamplesWithin(context.Background(), r, domain.DefaultWorkLimits(), exceptions...)
}

// RunExamplesWithin checks the examples of one rule, each example spending
// its own budget of the given limits.
func RunExamplesWithin(ctx context.Context, r catalog.Rule, limits domain.WorkLimits, exceptions ...catalog.Exception) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if r.Examples == nil {
		return nil
	}
	solo := r
	solo.Action = domain.Enforce
	solo.Examples = nil
	engine, err := detect.New(catalog.Catalog{Rules: []catalog.Rule{solo}, Exceptions: exceptions})
	if err != nil {
		return err
	}
	run := func(list string, texts []string, want bool) error {
		for i, text := range texts {
			if err := ctx.Err(); err != nil {
				return err
			}
			budget, err := domain.NewWorkBudget(limits)
			if err != nil {
				return err
			}
			res, err := engine.DetectSampleWithBudget(ctx, text, r.Field, budget)
			if err != nil {
				return err
			}
			found := slices.ContainsFunc(res.Findings, func(f domain.Finding) bool { return f.RuleID == r.ID })
			if found != want {
				detail := "the rule finds nothing in this text"
				if found {
					detail = "the rule finds a value in this text"
				}
				return &catalog.ConfigError{Kind: catalog.ConfigErrorExample, RuleID: r.ID, Field: fmt.Sprintf("examples.%s[%d]", list, i), Detail: detail}
			}
		}
		return nil
	}
	if err = run("match", r.Examples.Match, true); err != nil {
		return err
	}
	return run("skip", r.Examples.Skip, false)
}
