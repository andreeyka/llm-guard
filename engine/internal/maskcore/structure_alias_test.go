package maskcore

import (
	"encoding/json"
	"fmt"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/protocol"
	"io"
	"strings"
	"testing"
)

func TestBoxSharingAnIssuedPointIsMaskedWhole(t *testing.T) {
	eng := testEngine(t)
	parent := Turn{Masks: builtinMasks(t)}
	out, err := parent.Mask(t.Context(), eng, domain.Mask, domain.WireFormatOpenAIChat, []byte(`{"point":{"lat":55.7558,"lon":37.6173}}`))
	if err != nil {
		t.Fatal(err)
	}
	var point struct{ Point struct{ Lat, Lon float64 } }
	if err := json.Unmarshal(out, &point); err != nil {
		t.Fatal(err)
	}
	if len(parent.Occurrences) != 2 {
		t.Fatalf("point not masked: %s", out)
	}
	for _, corner := range []string{"southwest", "northeast"} {
		t.Run(corner, func(t *testing.T) {
			lat, lon := point.Point.Lat, point.Point.Lon
			west, south, east, north := lon, lat, lon+0.001, lat+0.001
			if corner == "northeast" {
				west, south, east, north = lon-0.001, lat-0.001, lon, lat
			}
			body := []byte(fmt.Sprintf(`{"box":{"type":"Feature","bbox":[%g,%g,%g,%g]}}`, west, south, east, north))
			child := Turn{Snapshot: parent.Snapshot, Masks: parent.Masks}
			masked, err := child.Mask(t.Context(), eng, domain.Mask, domain.WireFormatOpenAIChat, body)
			if err != nil || len(child.Occurrences) != 4 {
				t.Fatalf("box: %s, hits %d, %v", masked, len(child.Occurrences), err)
			}
		})
	}
	child := Turn{Snapshot: parent.Snapshot, Masks: parent.Masks}
	unchanged, err := child.Mask(t.Context(), eng, domain.Mask, domain.WireFormatOpenAIChat, out)
	if err != nil || string(unchanged) != string(out) || len(child.Occurrences) != 0 {
		t.Fatalf("issued point changed: %s, %v", unchanged, err)
	}
}

func TestTildeHistoryIsOrdinaryText(t *testing.T) {
	const old = "~gDabc12345~"
	var tr Turn
	secret, _ := domain.NewSecretText("old.test")
	if err := tr.Snapshot.Pairs.Remember(old, secret); err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"choices":[{"message":{"content":"` + old + `"}}]}`)
	got, err := protocol.Demask(t.Context(), body, domain.WireFormatOpenAIChat, &tr)
	if err != nil || string(got) != string(body) {
		t.Fatalf("restored tilde: %s %v", got, err)
	}
	delta := func(s string) string { return wireDelta(domain.WireFormatOpenAIChat, 0, s) }
	events := delta("~gD") + delta("abc12345~")
	got, err = io.ReadAll(protocol.NewWireStream(t.Context(), strings.NewReader(events), domain.WireFormatOpenAIChat, &tr, 2048))
	if err != nil || string(got) != events {
		t.Fatalf("held tilde: %s %v", got, err)
	}
}
