package guard

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestEnhancedConfiguredToolPoint(t *testing.T) {
	a, _ := fixtureAddon(t)
	a.cfg.MaskStyle = "enhanced"
	const args = `{"city":"Москва","lon":37.617,"other":55.755,"lat":55.755,"latitude":55.755}`
	body := `{"messages":[{"role":"assistant","content":[{"type":"tool_use","name":"map","id":"id","input":` + args + `}]}]}`
	f := startTurn(a, "/v1/messages", body)
	var masked struct {
		Messages []struct {
			Content []struct{ Input json.RawMessage }
		}
	}
	if err := json.Unmarshal(f.Request.Body, &masked); err != nil {
		t.Fatal(err)
	}
	input := masked.Messages[0].Content[0].Input
	var point struct {
		Lat, Latitude, Lon, Other float64
		City                      string
	}
	if err := json.Unmarshal(input, &point); err != nil {
		t.Fatal(err)
	}
	if point.Lat != point.Latitude || point.Lat == 55.755 || point.Lon == 37.617 || point.Other != 55.755 || point.City == "Москва" {
		t.Fatalf("unexpected upstream arguments %s", input)
	}
	got := finishJSON(t, a, f, `{"content":[{"type":"tool_use","name":"map","id":"id","input":`+string(input)+`}]}`)
	if !strings.Contains(got, args) {
		t.Fatalf("round trip: %s", got)
	}
}

func TestEnhancedDeclinedCityInContinuation(t *testing.T) {
	a, _ := fixtureAddon(t)
	a.cfg.MaskStyle = "enhanced"
	f := startTurn(a, "/v1/responses", `{"input":"Я в Москве."}`)
	var masked struct{ Input string }
	if err := json.Unmarshal(f.Request.Body, &masked); err != nil {
		t.Fatal(err)
	}
	city := strings.TrimSuffix(strings.TrimPrefix(masked.Input, "Я в "), ".")
	if !strings.HasSuffix(city, "е") || city == "Москве" {
		t.Fatalf("expected an inflected fictional city in %q", masked.Input)
	}
	// Both feminine paradigms used for Moscow form the genitive with -ы.
	genitive := strings.TrimSuffix(city, "е") + "ы"
	finishJSON(t, a, f, `{"id":"city1","status":"completed","output":[]}`)

	next := startTurn(a, "/v1/responses", `{"previous_response_id":"city1","input":"А откуда едем?"}`)
	answer := `{"id":"city2","status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"Из ` + genitive + `."}]}]}`
	if got := finishJSON(t, a, next, answer); !strings.Contains(got, "Из Москвы.") {
		t.Fatal(got)
	}
	// The same word in an unrelated turn has no authority to restore Moscow.
	other := startTurn(a, "/v1/responses", `{"input":"Откуда?"}`)
	if got := finishJSON(t, a, other, answer); !strings.Contains(got, genitive) {
		t.Fatal(got)
	}
}

func TestEnhancedGeoJSONNumbersInEncodedArguments(t *testing.T) {
	a, _ := fixtureAddon(t)
	a.cfg.MaskStyle = "enhanced"
	const point = `{"type":"Point","coordinates":[1.2e2,55.7000,110],"zoom":15}`
	body, _ := json.Marshal(map[string]any{"input": []any{map[string]any{"type": "function_call", "call_id": "c", "name": "map", "arguments": point}}})
	f := startTurn(a, "/v1/responses", string(body))
	var request struct{ Input []struct{ Arguments string } }
	if err := json.Unmarshal(f.Request.Body, &request); err != nil {
		t.Fatal(err)
	}
	var synthetic struct {
		Type        string    `json:"type"`
		Coordinates []float64 `json:"coordinates"`
		Zoom        int       `json:"zoom"`
	}
	if err := json.Unmarshal([]byte(request.Input[0].Arguments), &synthetic); err != nil {
		t.Fatal(err)
	}
	if len(synthetic.Coordinates) != 3 || synthetic.Coordinates[0] == 120 || synthetic.Coordinates[1] == 55.7 || synthetic.Coordinates[2] != 110 || synthetic.Zoom != 15 {
		t.Fatalf("point not transformed: %s", request.Input[0].Arguments)
	}
	// A client may serialize equal values differently (exponent, trailing zeros).
	args, _ := json.Marshal(synthetic)
	answer, _ := json.Marshal(map[string]any{"output": []any{map[string]string{"type": "function_call", "name": "map", "arguments": string(args)}}})
	raw := finishJSON(t, a, f, string(answer))
	var response struct{ Output []struct{ Arguments string } }
	if err := json.Unmarshal([]byte(raw), &response); err != nil {
		t.Fatal(err)
	}
	if response.Output[0].Arguments != point {
		t.Fatalf("round trip %s; upstream %s", response.Output[0].Arguments, request.Input[0].Arguments)
	}
}

// Synonyms of one axis that disagree name no single point. The numbers pass
// through, and the rest of the request and of the response is still processed.
func TestEnhancedAmbiguousPointKeepsMasking(t *testing.T) {
	a, _ := fixtureAddon(t)
	a.cfg.MaskStyle = "enhanced"
	const args = `{"lat":1.5,"latitude":2.5,"lon":3.5}`
	call := `{"type":"tool_use","name":"map","id":"id","input":` + args + `}`
	f := startTurn(a, "/v1/messages", `{"messages":[{"role":"user","content":"mail ivan@corp.ru"},{"role":"assistant","content":[`+call+`]}]}`)
	var masked struct {
		Messages []struct{ Content json.RawMessage }
	}
	if err := json.Unmarshal(f.Request.Body, &masked); err != nil {
		t.Fatal(err)
	}
	var mail string
	if err := json.Unmarshal(masked.Messages[0].Content, &mail); err != nil {
		t.Fatal(err)
	}
	if x := a.flow(f); x == nil || x.status != "masked" || strings.Contains(mail, "ivan") || strings.Contains(mail, "corp.ru") {
		t.Fatalf("request left unmasked: %s", f.Request.Body)
	}
	if !strings.Contains(string(masked.Messages[1].Content), args) {
		t.Fatalf("ambiguous point changed: %s", masked.Messages[1].Content)
	}
	alias := strings.TrimPrefix(mail, "mail ")
	got := finishJSON(t, a, f, `{"content":[{"type":"text","text":"write to `+alias+`"},`+call+`]}`)
	if !strings.Contains(got, "write to ivan@corp.ru") || !strings.Contains(got, args) {
		t.Fatalf("response not restored: %s", got)
	}
}

// A client that resends its history must produce the same upstream bytes, or
// the provider's prompt cache misses on every turn.
func TestEnhancedAliasesAreStableAcrossRequests(t *testing.T) {
	a, _ := fixtureAddon(t)
	a.cfg.MaskStyle = "enhanced"
	const first = `{"role":"user","content":"Я в Москве, ivan@corp.ru, 55.7558, 37.6173, UTC+3, 2026-11-28T12:00:00+03:00"}`
	one := startTurn(a, "/v1/chat/completions", `{"messages":[`+first+`]}`)
	masked := strings.TrimSuffix(strings.TrimPrefix(string(one.Request.Body), `{"messages":[`), `]}`)
	if masked == first || strings.Contains(masked, "Москве") || strings.Contains(masked, "ivan") {
		t.Fatalf("not masked: %s", one.Request.Body)
	}
	next := startTurn(a, "/v1/chat/completions", `{"messages":[`+first+`,{"role":"user","content":"а теперь из Казани"}]}`)
	if !strings.HasPrefix(string(next.Request.Body), `{"messages":[`+masked+`,`) {
		t.Fatalf("history prefix changed:\n%s\n%s", one.Request.Body, next.Request.Body)
	}
}
