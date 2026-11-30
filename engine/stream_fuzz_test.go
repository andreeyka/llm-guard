package engine_test

import (
	"encoding/json"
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

// claudeText joins the text deltas of a Claude stream for any line ending.
func claudeText(t testing.TB, sse string) string {
	t.Helper()
	norm := strings.ReplaceAll(strings.ReplaceAll(sse, "\r\n", "\n"), "\r", "\n")
	var out strings.Builder
	for _, line := range strings.Split(norm, "\n") {
		data, ok := strings.CutPrefix(line, "data:")
		if !ok {
			continue
		}
		var ev struct {
			Type  string
			Delta struct{ Type, Text string }
		}
		if err := json.Unmarshal([]byte(strings.TrimPrefix(data, " ")), &ev); err != nil {
			t.Fatalf("frame %q: %v", data, err)
		}
		if ev.Type == "content_block_delta" {
			out.WriteString(ev.Delta.Text)
		}
	}
	return out.String()
}

func chunked(input string, cuts []byte) []string {
	var chunks []string
	for i := 0; len(input) > 0; i++ {
		n := len(input)
		if len(cuts) > 0 {
			n = min(int(cuts[i%len(cuts)])%17+1, len(input))
		}
		chunks, input = append(chunks, input[:n]), input[n:]
	}
	return chunks
}

// FuzzStreamCuts feeds one restorable stream in chunks of arbitrary sizes:
// every marker, multi-byte rune, JSON escape, CR, LF and "data:" prefix can
// be cut at any byte, in Chat (unnamed events, choice lanes) and Claude
// (named events, block lanes). The restored text never depends on the cuts.
func FuzzStreamCuts(f *testing.F) {
	shared := newWorld(f)
	f.Add([]byte{1}, uint8(0), false)
	f.Add([]byte{3, 7, 1, 250}, uint8(1), true)
	f.Add([]byte{2}, uint8(2), false)
	f.Add([]byte{5, 1, 1, 1, 9}, uint8(3), true)
	f.Add([]byte{64, 1, 33}, uint8(1), false)
	f.Fuzz(func(t *testing.T, cuts []byte, variant uint8, claude bool) {
		w := shared.on(t)
		format := engine.OpenAIChat
		x := w.begin(format, true)
		request := chatRequest("##"+email+"## ##"+email2+"##", true)
		if claude {
			format = engine.Claude
			x = w.begin(format, true)
			request = claudeRequest("##"+email+"## ##"+email2+"##", "")
		}
		tok := tokens(t, w.mask(x, format, request).Body, email, email2)
		a, b := tok[0], tok[1]
		half := len(b) / 2
		want := "été \"q\" ✓ " + email + " and " + email2 + " 終"
		var input string
		if claude {
			input = claudeStream("msg_f", "été \"q\" ✓ "+a+" ", "and "+b[:half], b[half:]+" 終")
		} else {
			input = chatFrame(0, "été \"q\" ✓ "+a+" ") + chatFrame(0, "and "+b[:half]) + chatFrame(0, b[half:]+" 終") + chatEnd(0) + chatDone
		}
		input = sseVariant(input, variant)
		got, last := run(t, w.stream(x, sseInfo(format)), chunked(input, cuts)...)
		if last.Action != engine.Deliver || strings.Contains(got, "dlp:") {
			t.Fatalf("variant %d claude=%v: %v %q", variant, claude, last.Action, got)
		}
		text := ""
		if claude {
			text = claudeText(t, got)
		} else {
			text = sseContent(t, got)[0]
		}
		if text != want {
			t.Fatalf("variant %d claude=%v: %q", variant, claude, text)
		}
		if c := x.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded}); !c.Done {
			t.Fatal(c.Fault)
		}
	})
}

// FuzzStreamRollback breaks a stream with a malformed frame at any position
// and cuts it anywhere. Output is always restored frames that were already
// handed out, followed by the exact upstream bytes of the rest: never
// restored text after the rollback point, never a lost or repeated byte.
func FuzzStreamRollback(f *testing.F) {
	shared := newWorld(f)
	f.Add([]byte{1}, uint8(0), uint8(0))
	f.Add([]byte{200}, uint8(2), uint8(1))
	f.Add([]byte{3, 9, 1}, uint8(4), uint8(3))
	f.Fuzz(func(t *testing.T, cuts []byte, broken uint8, variant uint8) {
		w := shared.on(t)
		x, tok := w.streamedChat(email)
		frames := []string{chatFrame(0, "a "+tok[0]), chatFrame(0, "b "+tok[0]), chatFrame(0, "c "+tok[0]), chatFrame(0, "d "+tok[0])}
		at := int(broken) % (len(frames) + 1)
		frames = append(frames[:at], append([]string{"data: {broken\n\n"}, frames[at:]...)...)
		for i := range frames {
			frames[i] = sseVariant(frames[i], variant)
		}
		s := w.stream(x, sseInfo(engine.OpenAIChat))
		var got strings.Builder
		for _, c := range chunked(strings.Join(frames, ""), cuts) {
			for _, b := range s.Push(bg, []byte(c)).Output {
				got.Write(b)
			}
		}
		end := s.Finish(bg, engine.StreamEnd{Kind: engine.CleanEOF})
		for _, b := range end.Output {
			got.Write(b)
		}
		if end.Action != engine.PassUpstream || !end.Partial {
			t.Fatalf("broken stream: %v", end.Action)
		}
		for k := 0; k <= at; k++ {
			want := strings.ReplaceAll(strings.Join(frames[:k], ""), tok[0], email) + strings.Join(frames[k:], "")
			if got.String() == want {
				return
			}
		}
		t.Fatalf("output is not a restored prefix and an exact rest:\n%q", got.String())
	})
}
