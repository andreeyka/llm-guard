package guard

import (
	"bytes"
	"slices"
	"strconv"
	"testing"

	"llm-guard/internal/catalog"
	"llm-guard/internal/detect"
	"llm-guard/internal/domain"
)

func TestStructuredCoordinatePolicy(t *testing.T) {
	source, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(source.Rules, func(r catalog.Rule) bool { return r.ID == "coordinates_decimal" })
	if i < 0 {
		t.Fatal("missing coordinates_decimal")
	}
	rule := source.Rules[i]
	rule.Scope = catalog.Scope{
		Endpoints:    []string{"openai-responses"},
		Paths:        []string{"/input/0/arguments/**"},
		ExcludePaths: []string{"/input/*/arguments/blocked/lon", "/input/*/arguments/synonyms/lat", "/input/*/arguments/partial/bbox/1"},
	}
	const args = `{"point":{"lat":29,"lng":54},"feature":{"type":"Feature","bbox":[10,20,30,40]},"blocked":{"lat":31,"lon":52},"synonyms":{"lat":28,"latitude":28,"lon":52},"partial":{"type":"Feature","bbox":[30,1,60,2]},"except":{"latitude":12,"longitude":9},"whole":{"lon":35,"lat":21},"boxExcept":{"type":"Feature","bbox":[1,2,3,4]}}`
	body := []byte(`{"input":[{"type":"function_call","arguments":` + strconv.Quote(args) + `}]}`)
	want := []string{"29", "54", "10", "20", "30", "40"}
	for _, action := range []domain.RuleAction{domain.Enforce, domain.Observe} {
		rule.Action = action
		engine, err := detect.New(catalog.Catalog{
			Rules: []catalog.Rule{rule},
			Exceptions: []catalog.Exception{
				{Value: "9", Types: []domain.EntityType{domain.EntityTypeCoordinates}},
				{Pattern: "^21, 35$", Rules: []domain.RuleID{rule.ID}},
				{Value: "1,2,3,4"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, endpoint := range []string{"openai-responses", "compatible"} {
			tr := Turn{MaskStyle: "enhanced", endpoint: endpoint}
			got, err := tr.Mask(t.Context(), engine, domain.Mask, domain.WireFormatOpenAIResponses, body)
			if err != nil {
				t.Fatal(err)
			}
			hits := tr.Occurrences
			if action == domain.Observe {
				if !bytes.Equal(got, body) || len(hits) != 0 {
					t.Fatal("observed coordinates changed the request")
				}
				hits, err = tr.ObserveRules(t.Context(), engine.Observer(), domain.WireFormatOpenAIResponses, body, domain.DefaultWorkLimits())
				if err != nil || tr.Snapshot.ChainID != "" || len(tr.Snapshot.Pairs.AliasForms()) != 0 {
					t.Fatalf("observation persisted mappings or failed: %v", err)
				}
			}
			if endpoint != "openai-responses" {
				if len(hits) != 0 || !bytes.Equal(got, body) {
					t.Fatalf("wrong endpoint masked or observed: %s, %v", got, hits)
				}
				continue
			}
			var values []string
			for _, hit := range hits {
				value := hit.Original.Reveal()
				if string(body[hit.Source.Start:hit.Source.End]) != value || hit.Observed != (action == domain.Observe) {
					t.Fatalf("wrong observed direction or span: %+v", hit)
				}
				values = append(values, value)
			}
			if !slices.Equal(values, want) {
				t.Fatalf("%s hits: got %q want %q", action, values, want)
			}
		}
	}
}
