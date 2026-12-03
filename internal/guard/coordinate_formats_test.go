package guard

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine"
	"llm-guard/internal/config"
)

func TestCoordinateRecordRoundTrips(t *testing.T) {
	a, _ := fixtureAddon(t, enhanced)
	for _, tc := range []struct{ source, marker, private string }{
		{"POINT Z (120.500 -33.750 214)", "POINT Z (", "120.500"},
		{`<trkpt lon="-120.500" lat='33.750'><ele>320</ele></trkpt>`, "<ele>320</ele>", "120.500"},
		{"<coordinates>120.500,-33.750,214</coordinates>", ",214</coordinates>", "120.500"},
		{"4807.038,N,01131.000,E", ",", "4807.038"},
		{"$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47", "$GPGGA,123519,", "4807.038"},
	} {
		t.Run(tc.marker, func(t *testing.T) {
			body, _ := json.Marshal(map[string]string{"input": tc.source})
			f := startTurn(a, "/v1/responses", string(body))
			var data struct{ Input string }
			if err := json.Unmarshal(f.Request.Body, &data); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(data.Input, tc.marker) || strings.Contains(data.Input, tc.private) || strings.Contains(data.Input, "[dlp:") {
				t.Fatalf("upstream: %q", data.Input)
			}
			resp, _ := json.Marshal(map[string]any{"output": []any{map[string]any{"type": "message", "content": []any{map[string]string{"type": "output_text", "text": data.Input}}}}})
			var reply struct {
				Output []struct{ Content []struct{ Text string } }
			}
			if err := json.Unmarshal([]byte(finishJSON(t, a, f, string(resp))), &reply); err != nil || reply.Output[0].Content[0].Text != tc.source {
				t.Fatalf("restore: %+v %v", reply, err)
			}
		})
	}
}

func TestGeoJSONGeometryCollectionMasksAllPositions(t *testing.T) {
	a, _ := fixtureAddon(t, enhanced)
	const geometry = `{"type":"FeatureCollection","features":[{"type":"Feature","geometry":{"type":"GeometryCollection","geometries":[{"type":"Polygon","coordinates":[[[151.23,-33.85],[151.24,-33.85],[151.24,-33.86],[151.23,-33.85]]]},{"type":"MultiLineString","coordinates":[[[122.5,41.2,555],[122.6,41.3,666]]]}]},"properties":{"version":151.23}}]}`
	f := startTurn(a, "/v1/messages", `{"messages":[{"role":"assistant","content":[{"type":"tool_use","name":"map","id":"x","input":`+geometry+`}]}]}`)
	var req struct {
		Messages []struct {
			Content []struct{ Input json.RawMessage }
		}
	}
	if err := json.Unmarshal(f.Request.Body, &req); err != nil {
		t.Fatal(err)
	}
	masked := string(req.Messages[0].Content[0].Input)
	if strings.Contains(masked, "-33.85") || strings.Contains(masked, "122.5") || !strings.Contains(masked, `"version":151.23`) || !strings.Contains(masked, ",555]") {
		t.Fatalf("geometry: %s", masked)
	}
	resp := finishJSON(t, a, f, `{"content":[{"type":"tool_use","name":"map","id":"x","input":`+masked+`}]}`)
	if !strings.Contains(resp, geometry) {
		t.Fatalf("restoration: %s", resp)
	}
}

func TestEnhancedCoordinateFormatsThroughProxy(t *testing.T) {
	a, _ := fixtureAddon(t, enhanced)
	for _, tc := range []struct{ prefix, value, suffix string }{
		{"", "55,7558; 37,6173", ""},
		{"GPS: ", "55, 37", ""},
		{"", "37°37′03″ в. д., 55°45′21″ с. ш.", ""},
		{"", "N55°45.348′ E37°37.038′", ""},
		{"", "-3352.21+15112.55+20/", ""},
		{"geo:", "55,37", ",10;u=3"},
		{"", "33U 448251 5411932", ""},
		{"", "31UDQ4825111932", ""},
		{"", "849VCWC8+R9", ""},
		{"geohash: ", "u09tunqu", ""},
	} {
		t.Run(tc.value, func(t *testing.T) {
			source := tc.prefix + tc.value + tc.suffix
			wire, _ := json.Marshal(map[string]string{"input": source})
			f := startTurn(a, "/v1/responses", string(wire))
			var data struct{ Input string }
			if err := json.Unmarshal(f.Request.Body, &data); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(data.Input, tc.value) || strings.Contains(data.Input, "[dlp:") || !strings.HasPrefix(data.Input, tc.prefix) || !strings.HasSuffix(data.Input, tc.suffix) {
				t.Fatalf("upstream %q", data.Input)
			}
			resp, _ := json.Marshal(map[string]any{"output": []any{map[string]any{"type": "message", "content": []any{map[string]string{"type": "output_text", "text": data.Input}}}}})
			got := finishJSON(t, a, f, string(resp))
			var out struct {
				Output []struct{ Content []struct{ Text string } }
			}
			if err := json.Unmarshal([]byte(got), &out); err != nil || out.Output[0].Content[0].Text != source {
				t.Fatalf("downstream %s; masked %s; %v", got, data.Input, err)
			}
		})
	}
}

func TestGPSRecordCRCOnWire(t *testing.T) {
	a, _ := fixtureAddon(t, enhanced)
	const input = "$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47"
	f := startTurn(a, "/v1/responses", `{"input":"`+input+`"}`)
	var out struct{ Input string }
	if err := json.Unmarshal(f.Request.Body, &out); err != nil {
		t.Fatal(err)
	}
	body, checksum, ok := strings.Cut(out.Input, "*")
	if !ok || !strings.HasPrefix(body, "$GPGGA,123519,") || body == strings.Split(input, "*")[0] {
		t.Fatal(out.Input)
	}
	var want byte
	for i := 1; i < len(body); i++ {
		want ^= body[i]
	}
	if checksum != fmt.Sprintf("%02X", want) {
		t.Fatalf("%s has wrong checksum", out.Input)
	}
}

func TestQuotedAxisMembersRoundTrip(t *testing.T) {
	a, _ := fixtureAddon(t, enhanced)
	const point = `{"Latitude":"55.750","Longitude":"37.61","version":"37.61"}`
	f := startTurn(a, "/v1/messages", `{"messages":[{"role":"assistant","content":[{"type":"tool_use","name":"map","id":"x","input":`+point+`}]}]}`)
	var req struct {
		Messages []struct {
			Content []struct{ Input json.RawMessage }
		}
	}
	if err := json.Unmarshal(f.Request.Body, &req); err != nil {
		t.Fatal(err)
	}
	masked := string(req.Messages[0].Content[0].Input)
	if strings.Contains(masked, `"Latitude":"55.750"`) || !strings.Contains(masked, `"Longitude":"`) || !strings.Contains(masked, `"version":"37.61"`) {
		t.Fatal(masked)
	}
	resp := finishJSON(t, a, f, `{"content":[{"type":"tool_use","name":"map","id":"x","input":`+masked+`}]}`)
	if !strings.Contains(resp, point) {
		t.Fatal(resp)
	}
}

func TestCoordinatesBothProfilesAndSSE(t *testing.T) {
	for _, mode := range []string{"token", "alias"} {
		t.Run(mode, func(t *testing.T) {
			a, _ := fixtureAddon(t, func(c *config.Config) { c.Bootstrap.GroupMasks = map[string]string{"*": mode} })
			const original = "N55°45.348′ E37°37.038′"
			request, _ := json.Marshal(map[string]any{"stream": true, "messages": []map[string]string{{"role": "user", "content": original}}})
			f := startTurn(a, "/v1/chat/completions", string(request))
			var masked struct{ Messages []struct{ Content string } }
			if err := json.Unmarshal(f.Request.Body, &masked); err != nil || masked.Messages[0].Content == original {
				t.Fatal(string(f.Request.Body), err)
			}
			input := masked.Messages[0].Content
			if strings.HasPrefix(input, "[dlp:coordinates:") != (mode == "token") {
				t.Fatal(input)
			}
			runes := []rune(input)
			cut := len(runes) / 2
			wire := wireDelta(engine.OpenAIChat, 0, string(runes[:cut])) + wireDelta(engine.OpenAIChat, 0, string(runes[cut:])+"!") + "data: [DONE]\r\n\r\n"
			if response := streamThrough(t, a, f, strings.NewReader(wire)); !strings.Contains(response, original) {
				t.Fatal(response)
			}
		})
	}
}
