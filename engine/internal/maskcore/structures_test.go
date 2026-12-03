package maskcore

import (
	"encoding/json"
	"github.com/andreeyka/llm-guard/engine/internal/alias"
	"reflect"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/protocol"
)

// Numbers get aliases of the same shape in every style, since a marker cannot
// stand in for a number. The response is restored however the model spells
// them.
func TestStructuresInEveryStyle(t *testing.T) {
	const input = `{"lat":55.750,"lon":37.6,"box":{"type":"Feature","bbox":[37.3,55.5,37.9,55.9]}}`
	body := `{"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"1","name":"map","input":` + input + `}]}]}`
	for _, style := range []*alias.Set{builtinMasks(t), aliasMasks(t)} {
		tr := Turn{Masks: style}
		out, err := tr.Mask(t.Context(), testEngine(t), domain.Mask, domain.WireFormatClaude, []byte(body))
		if err != nil || len(tr.Occurrences) != 6 {
			t.Fatalf("%+v: %s, %d hits, %v", style, out, len(tr.Occurrences), err)
		}
		for _, number := range []string{"55.750", "37.6,", "37.3", "55.9"} {
			if strings.Contains(string(out), number) {
				t.Fatalf("%+v left %s: %s", style, number, out)
			}
		}
		if strings.Contains(string(out), "dlp:") {
			t.Fatalf("a marker replaced a number: %s", out)
		}
		masked := string(out)
		masked = masked[strings.Index(masked, `"input":`)+len(`"input":`) : len(masked)-len(`}]}]}`)]
		// A JSON serializer respells the numbers, here -41.0 as -41.
		var decoded any
		if err := json.Unmarshal([]byte(masked), &decoded); err != nil {
			t.Fatal(err)
		}
		respelled, _ := json.Marshal(decoded)
		response := `{"content":[{"type":"tool_use","id":"2","name":"map","input":` + string(respelled) + `}]}`
		restored, hits, err := protocol.DemaskObserved(t.Context(), []byte(response), domain.WireFormatClaude, &tr)
		var got, want any
		json.Unmarshal(restored, &got)
		json.Unmarshal([]byte(`{"content":[{"type":"tool_use","id":"2","name":"map","input":`+input+`}]}`), &want)
		rules := map[domain.RuleID]int{}
		for _, h := range hits {
			rules[h.RuleID]++
		}
		if err != nil || !reflect.DeepEqual(got, want) || !reflect.DeepEqual(rules, map[domain.RuleID]int{"coordinates_point": 2, "coordinates_bbox": 4}) {
			t.Fatalf("%+v restored %s, %+v, %v", style, restored, hits, err)
		}
	}
}

func TestRedactedStructureIsZero(t *testing.T) {
	body := `{"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"1","name":"map","input":{"lat":55.75,"lon":37.6}}]}]}`
	tr := Turn{}
	out, err := tr.Mask(t.Context(), testEngine(t), domain.Redact, domain.WireFormatClaude, []byte(body))
	if err != nil || !strings.Contains(string(out), `{"lat":0,"lon":0}`) {
		t.Fatalf("%s %v", out, err)
	}
}
