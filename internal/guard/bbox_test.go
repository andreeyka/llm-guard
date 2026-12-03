package guard

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine"
)

func TestEnhancedGeoJSONBoundingBox(t *testing.T) {
	rec := &recorder{}
	a := newAddon(t, fixtureConfig(t, enhanced), fixtureRules(t), Services{State: memoryStore(t, nil), Journal: rec, Capture: JournalCapture(false, true)})
	for _, box := range []string{"[160,-45,-170,10]", "[-120.10,15.1,123,-81.50,44.80,321]"} {
		args := `{"type":"FeatureCollection","features":[],"bbox":` + box + `}`
		body := `{"messages":[{"role":"assistant","content":[{"type":"tool_use","name":"map","id":"c","input":` + args + ` }]}]}`
		f := startTurn(a, "/v1/messages", body)
		var request struct {
			Messages []struct {
				Content []struct{ Input json.RawMessage }
			}
		}
		if err := json.Unmarshal(f.Request.Body, &request); err != nil {
			t.Fatal(err)
		}
		up := request.Messages[0].Content[0].Input
		var obj struct{ Bbox []float64 }
		if err := json.Unmarshal(up, &obj); err != nil {
			t.Fatal(err)
		}
		var orig []float64
		json.Unmarshal([]byte(box), &orig)
		d := len(orig) / 2
		b := obj.Bbox
		if len(b) != len(orig) || (orig[0] > orig[d]) != (b[0] > b[d]) || b[1] > b[d+1] {
			t.Fatalf("invalid bbox %s", up)
		}
		for _, i := range []int{0, 1, d, d + 1} {
			if b[i] == orig[i] {
				t.Fatalf("exposed extent in %s", up)
			}
		}
		if d == 3 && (orig[2] != b[2] || orig[5] != b[5]) {
			t.Fatalf("altitude changed in %s", up)
		}
		out := finishJSON(t, a, f, `{"content":[{"type":"tool_use","name":"x","id":"x","input":`+string(up)+`}]}`)
		if !strings.Contains(out, args) {
			t.Fatalf("unable to restore %s to %s", out, args)
		}
		if !revealing(t, a, engine.Claude, body) {
			t.Fatal("EvaluateExamples missed raw extent")
		}
		if ev := rec.event(t, f); ev.Capture == nil || ev.Capture.OriginalRequest.Available {
			t.Fatal("private journal retained raw extent")
		}
	}
}
