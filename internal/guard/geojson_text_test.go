package guard

import (
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/domain"
	"github.com/andreeyka/llm-guard/engine/protocol"
)

func TestRawGeoJSONPointInTextAndStream(t *testing.T) {
	a, _ := fixtureAddon(t)
	tr := Turn{Style: Style{Aliases: true}}
	const position = `[-123.780, 35.81, 100]`
	const geo = `{"type":"Point","coordinates":` + position + `}`
	source := "Map:\n```json\n" + geo + "\n```"
	raw, _ := json.Marshal(map[string]string{"input": source})
	out, err := tr.Mask(t.Context(), a.rules.Engine(), domain.Mask, domain.WireFormatOpenAIResponses, raw)
	if err != nil {
		t.Fatal(err)
	}
	var request struct{ Input string }
	if err = json.Unmarshal(out, &request); err != nil {
		t.Fatal(err)
	}
	left := strings.Index(request.Input, "[")
	right := strings.Index(request.Input, "]")
	if left < 0 || right < left {
		t.Fatal(request.Input)
	}
	masked := request.Input[left : right+1]
	var p []float64
	if err := json.Unmarshal([]byte(masked), &p); err != nil || len(p) != 3 || p[0] == -123.780 || p[1] == 35.81 || p[1] < -90 || p[1] > 90 || p[2] != 100 {
		t.Fatalf("invalid upper point %s", masked)
	}
	if strings.Replace(request.Input, masked, position, 1) != source {
		t.Fatalf("non-point text changed: %s", request.Input)
	}
	f := domain.WireFormatOpenAIChat
	split := len(masked) / 2
	wire := wireDelta(f, 0, masked[:split]) + wireDelta(f, 0, masked[split:]) + "data: [DONE]\n\n"
	s := protocol.NewWireStream(t.Context(), strings.NewReader(wire), f, &tr, 65536)
	answer, err := io.ReadAll(s)
	if err != nil || !strings.Contains(string(answer), position) {
		t.Fatalf("stream: %s, %v", answer, err)
	}
}
