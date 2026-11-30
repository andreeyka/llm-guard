package engine_test

import (
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine"
)

// sseVariant rewrites an LF-framed SSE stream into another valid framing.
func sseVariant(sse string, variant uint8) string {
	switch variant % 4 {
	case 1:
		return strings.ReplaceAll(sse, "\n", "\r\n")
	case 2:
		return strings.ReplaceAll(sse, "\n", "\r")
	case 3:
		return strings.ReplaceAll(sse, "data: ", "data:")
	}
	return sse
}

// sseContent joins streamed chat content per choice for any SSE line ending
// and with or without the space after "data:".
func sseContent(t testing.TB, sse string) map[int]string {
	t.Helper()
	norm := strings.ReplaceAll(strings.ReplaceAll(sse, "\r\n", "\n"), "\r", "\n")
	var lf strings.Builder
	for _, line := range strings.Split(norm, "\n") {
		if data, ok := strings.CutPrefix(line, "data:"); ok {
			line = "data: " + strings.TrimPrefix(data, " ")
		}
		lf.WriteString(line + "\n")
	}
	return laneText(t, lf.String())
}

// FuzzStreamCuts feeds one restorable stream in chunks of arbitrary sizes:
// every marker, multi-byte rune, JSON escape, CR, LF and "data:" prefix can
// be cut at any byte. The restored content never depends on the cuts.
func FuzzStreamCuts(f *testing.F) {
	shared := newWorld(f)
	f.Add([]byte{1}, uint8(0))
	f.Add([]byte{3, 7, 1, 250}, uint8(1))
	f.Add([]byte{2}, uint8(2))
	f.Add([]byte{5, 1, 1, 1, 9}, uint8(3))
	f.Add([]byte{64, 1, 33}, uint8(1))
	f.Fuzz(func(t *testing.T, cuts []byte, variant uint8) {
		w := shared.on(t)
		x, tok := w.streamedChat(email, email2)
		a, b := tok[0], tok[1]
		half := len(b) / 2
		input := chatFrame(0, "été \"q\" ✓ "+a+" ") + chatFrame(0, "and "+b[:half]) + chatFrame(0, b[half:]+" 終") + chatEnd(0) + chatDone
		input = sseVariant(input, variant)
		var chunks []string
		rest := input
		for i := 0; len(rest) > 0; i++ {
			n := len(rest)
			if len(cuts) > 0 {
				n = min(int(cuts[i%len(cuts)])%17+1, len(rest))
			}
			chunks, rest = append(chunks, rest[:n]), rest[n:]
		}
		got, last := run(t, w.stream(x, sseInfo(engine.OpenAIChat)), chunks...)
		if last.Action != engine.Deliver || strings.Contains(got, "dlp:") {
			t.Fatalf("variant %d: %v %q", variant, last.Action, got)
		}
		if lanes := sseContent(t, got); lanes[0] != "été \"q\" ✓ "+email+" and "+email2+" 終" {
			t.Fatalf("variant %d: %q", variant, lanes[0])
		}
		if c := x.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded}); !c.Done {
			t.Fatal(c.Fault)
		}
	})
}
