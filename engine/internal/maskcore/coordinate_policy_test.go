package maskcore

import (
	"bytes"
	"slices"
	"strconv"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// A structure is one field at the path of its object or array, read by the
// structure rules. Scope, exceptions and observe mode apply to it whole.
func TestStructurePolicy(t *testing.T) {
	const args = `{"point":{"lat":29,"lng":54},"feature":{"type":"Feature","bbox":[10,20,30,40]},"blocked":{"lat":31,"lon":52},"synonyms":{"lat":28,"latitude":28,"lon":52},"except":{"latitude":12,"longitude":9},"whole":{"lon":35,"lat":21},"boxExcept":{"type":"Feature","bbox":[1,2,3,4]}}`
	body := []byte(`{"input":[{"type":"function_call","arguments":` + strconv.Quote(args) + `}]}`)
	want := []string{"29", "54", "10", "20", "30", "40", "28", "28", "52"}
	exceptions := []catalog.Exception{
		{Value: "12, 9", Types: []domain.EntityType{domain.EntityTypeCoordinates}},
		{Pattern: "^21, 35$", Rules: []domain.RuleID{"coordinates_point"}},
		{Value: "2, 1; 4, 3"},
	}
	for _, action := range []domain.RuleAction{domain.Enforce, domain.Observe} {
		engine := rulesFrom(t, exceptions, func(r *catalog.Rule) bool {
			r.Action = action
			r.Scope = catalog.Scope{
				Endpoints:    []string{"openai-responses"},
				Paths:        []string{"/input/0/arguments/**"},
				ExcludePaths: []string{"/input/*/arguments/blocked"},
			}
			return r.ID == "coordinates_point" || r.ID == "coordinates_bbox"
		})
		for _, endpoint := range []string{"openai-responses", "compatible"} {
			tr := Turn{Endpoint: endpoint, Masks: builtinMasks(t)}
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
				if err != nil || len(tr.Snapshot.Pairs.AliasForms()) != 0 {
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
