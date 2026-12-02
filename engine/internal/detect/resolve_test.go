package detect

import (
	"slices"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

func TestShadowedCandidates(t *testing.T) {
	r, err := catalog.DecodeRule([]byte(`id: general
category: PII
action: enforce
pattern: INV-[0-9]+
layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	specific := r
	specific.ID, specific.Specificity = "specific", catalog.SpecificityExplicitContext
	// Explicit context decides identical coverage between rules of one tier.
	specific.Tier = catalog.TierVendor
	specific.Pattern = "INV-42"
	gated := r
	gated.ID, gated.MinLength = "gated", 10
	e, err := New(catalog.Catalog{Rules: []catalog.Rule{r, specific, gated}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.Detect(t.Context(), "INV-42 INV-42")
	if err != nil || len(got.Findings) != 2 || got.Findings[0].RuleID != "specific" || got.Findings[1].RuleID != "specific" ||
		!slices.Equal(got.Lost, []domain.Shadowed{{Rule: "general", By: "specific", Count: 2}}) {
		t.Fatalf("overlap: %+v, %v", got, err)
	}
	got, err = e.Detect(t.Context(), "INV-7 INV-8")
	if err != nil || len(got.Findings) != 2 || got.Lost != nil {
		t.Fatalf("disjoint: %+v, %v", got, err)
	}
	r.Action, specific.Action = domain.Observe, domain.Observe
	e, err = New(catalog.Catalog{Rules: []catalog.Rule{r, specific}})
	if err != nil {
		t.Fatal(err)
	}
	got, err = e.Observer().Detect(t.Context(), "INV-42")
	if err != nil || len(got.Findings) != 1 || got.Lost != nil {
		t.Fatalf("observe rules: %+v, %v", got, err)
	}
}

func TestShadowedCandidateCoverage(t *testing.T) {
	group := &componentGroup{span: domain.Span{Start: 1, End: 6}}
	c := func(id domain.RuleID, a, b int, g *componentGroup) candidate {
		return candidate{group: g, finding: domain.Finding{RuleID: id, Action: domain.Enforce,
			Span: domain.Span{Start: domain.ByteOffset(a), End: domain.ByteOffset(b)}}}
	}
	all := []candidate{c("part", 1, 4, group), c("part", 2, 4, group), c("part", 5, 6, group)}
	res, err := resolveCandidates(all, &domain.WorkBudget{}, true)
	if err != nil || len(res.Findings) != 2 || res.Lost != nil {
		t.Fatalf("same rule: %+v, %v", res, err)
	}
	all = append(all, c("inside", 2, 3, nil), c("wide", 0, 7, nil), c("gap", 4, 5, nil))
	res, err = resolveCandidates(all, &domain.WorkBudget{}, true)
	if err != nil || !slices.Equal(res.Lost, []domain.Shadowed{{Rule: "inside", By: "part", Count: 1}}) {
		t.Fatalf("only fully covered candidates count: %+v, %v", res, err)
	}
}
