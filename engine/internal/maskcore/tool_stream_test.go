package maskcore

import (
	"encoding/json"
	"fmt"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/protocol"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestGeminiToolExchange(t *testing.T) {
	tr := Turn{}
	original, _ := domain.NewSecretText("synthetic \"O\\Brien\"")
	token, err := tr.Mint(t.Context(), domain.Value{Type: domain.EntityTypePersonName, Category: domain.CategoryPII, Original: original})
	if err != nil {
		t.Fatal(err)
	}
	in := fmt.Sprintf(`{"candidates":[{"content":{"parts":[{"functionCall":{"name":"synthetic","args":{"users":[%q]}}},{"functionResponse":{"name":"synthetic","response":{"user":%q}}}]}}]}`, token, token)
	out, err := protocol.Demask(t.Context(), []byte(in), domain.WireFormatGemini, &tr)
	if err != nil || !json.Valid(out) || strings.Contains(string(out), string(token)) {
		t.Fatal("ordinary response", string(out), err)
	}
	wire := "data: " + in + "\n\n"
	got, err := io.ReadAll(protocol.NewWireStream(t.Context(), strings.NewReader(wire), domain.WireFormatGemini, &tr, 65536))
	if err != nil || string(got) != "data: "+string(out)+"\n\n" {
		t.Fatal("snapshot", string(got), err)
	}
}

func TestInterleavedToolArguments(t *testing.T) {
	tr := Turn{}
	original, _ := domain.NewSecretText("synthetic \"O\\Brien\"")
	tok, err := tr.Mint(t.Context(), domain.Value{Type: domain.EntityTypePersonName, Category: domain.CategoryPII, Original: original})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []domain.WireFormat{domain.WireFormatGemini, domain.WireFormatOpenAIResponses, domain.WireFormatOpenAIChat, domain.WireFormatClaude} {
		for cut := 1; cut < len(tok); cut++ {
			var in, want strings.Builder
			for _, tail := range []bool{false, true} {
				for i := 0; i < 2; i++ {
					a, b := string(tok[:cut]), original.Reveal()
					if tail {
						a, b = string(tok[cut:]), ""
					}
					if f != domain.WireFormatGemini {
						if tail {
							a += `"}`
							b += `"}`
						} else {
							a = `{"name":"` + a
							quoted, _ := json.Marshal(b)
							b = `{"name":"` + string(quoted[1:len(quoted)-1])
						}
					}
					in.WriteString(syntheticArgFrame(f, i, a, tail))
					want.WriteString(syntheticArgFrame(f, i, b, tail))
				}
			}
			for i := 0; i < 2; i++ {
				var frame string
				switch f {
				case domain.WireFormatOpenAIResponses:
					frame = fmt.Sprintf("data: {\"type\":\"response.function_call_arguments.done\",\"item_id\":\"s%d\",\"arguments\":\"{}\"}\n\n", i)
				case domain.WireFormatClaude:
					frame = fmt.Sprintf("data: {\"type\":\"content_block_stop\",\"index\":%d}\n\n", i)
				case domain.WireFormatOpenAIChat:
					frame = "data: [DONE]\n\n"
				}
				in.WriteString(frame)
				want.WriteString(frame)
			}
			r := protocol.NewWireStream(t.Context(), strings.NewReader(in.String()), f, &tr, 65536)
			got, err := io.ReadAll(r)
			if err != nil || string(got) != want.String() {
				t.Fatalf("%s cut=%d: %s %v", f, cut, got, err)
			}
		}
	}
}

func syntheticArgFrame(f domain.WireFormat, i int, value string, tail bool) string {
	switch f {
	case domain.WireFormatGemini:
		return fmt.Sprintf("data: {\"candidates\":[{\"index\":0,\"content\":{\"parts\":[{\"functionCall\":{\"id\":\"s%d\",\"name\":\"synthetic\",\"partialArgs\":[{\"jsonPath\":\"$.name\",\"stringValue\":%q,\"willContinue\":%t}],\"willContinue\":%t}}]}}]}\n\n", i, value, !tail, !tail)
	case domain.WireFormatOpenAIResponses:
		return fmt.Sprintf("data: {\"type\":\"response.function_call_arguments.delta\",\"item_id\":\"s%d\",\"delta\":%q}\n\n", i, value)
	case domain.WireFormatOpenAIChat:
		return fmt.Sprintf("data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":%d,\"function\":{\"arguments\":%q}}]}}]}\n\n", i, value)
	default:
		return fmt.Sprintf("data: {\"type\":\"content_block_delta\",\"index\":%d,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":%q}}\n\n", i, value)
	}
}

func TestRestorationOccurrenceDelivery(t *testing.T) {
	tr := Turn{ExchangeID: "synthetic-exchange", RuleVersion: "rules-one"}
	_, err := tr.Mask(t.Context(), testEngine(t), domain.Mask, domain.WireFormatOpenAIResponses, []byte(`{"input":"ada@lab.test"}`))
	if err != nil {
		t.Fatal(err)
	}
	token := string(tr.Occurrences[0].Replacement)
	raw := fmt.Sprintf(`{"output":[{"type":"function_call","arguments":"{\"who\":\"%s\"}"}]}`, token)
	out, hits, err := protocol.DemaskObserved(t.Context(), []byte(raw), domain.WireFormatOpenAIResponses, &tr)
	if err != nil || len(hits) != 1 {
		t.Fatal(hits, err)
	}
	h := hits[0]
	if h.Path != "/output/0/arguments/who" || raw[h.Source.Start:h.Source.End] != token || string(out[h.Result.Start:h.Result.End]) != "ada" || h.Origin == nil || h.Origin.OccurrenceID != tr.Occurrences[0].ID {
		t.Fatal("incorrect response provenance", h)
	}

	first := syntheticArgFrame(domain.WireFormatGemini, 1, token[:4], false)
	second := syntheticArgFrame(domain.WireFormatGemini, 1, token[4:], true)
	src := first + ": synthetic heartbeat\n\n" + second + "data: {\"candidates\":[{\"index\":0,\"finishReason\":\"STOP\"}]}\n\n"
	r := protocol.NewWireStream(t.Context(), strings.NewReader(src), domain.WireFormatGemini, &tr, 65536)
	out, err = io.ReadAll(r)
	hits = r.ConfirmedOccurrences()
	if err != nil || len(hits) != 1 || len(r.ConfirmedThrough(len(first))) != 0 || r.Incomplete() {
		t.Fatal("incorrect confirmed deliveries", hits, err)
	}
	h = hits[0]
	if h.Path != "/candidates/0/content/parts/0/functionCall/partialArgs/0/stringValue" || len(h.Frames) != 2 || h.Frames[0] != 1 || h.Frames[1] != 3 || string(out[h.Result.Start:h.Result.End]) != "ada" || len(h.SourceParts) != 2 {
		t.Fatal("incorrect split spans", h)
	}
	if src[h.SourceParts[0].Start:h.SourceParts[0].End]+src[h.SourceParts[1].Start:h.SourceParts[1].End] != token {
		t.Fatal("wrong split source intervals", h)
	}
	r = protocol.NewWireStream(t.Context(), io.MultiReader(strings.NewReader(first), iotest.ErrReader(io.ErrUnexpectedEOF)), domain.WireFormatGemini, &tr, 65536)
	out, err = io.ReadAll(r)
	if err != io.ErrUnexpectedEOF || string(out) != first || len(r.ConfirmedOccurrences()) != 0 || !r.Incomplete() {
		t.Fatal("rollback reported undelivered restoration", err, string(out))
	}
}

func TestGeminiToolStreamAdmission(t *testing.T) {
	raw := []byte(`{"tools":[{"functionDeclarations":[{"name":"synthetic","description":"Synthetic tool","parameters":{"type":"OBJECT"}}]}],"toolConfig":{"functionCallingConfig":{"streamFunctionCallArguments":true}},"contents":[{"role":"user","parts":[{"functionResponse":{"id":"synthetic-call","name":"synthetic","response":{"data":"ada@lab.test"}}}]}]}`)
	doc, err := protocol.PrepareRequestDocument(raw)
	if err != nil {
		t.Fatal(err)
	}
	if supported, extended := doc.MaskedStreamSupport(domain.WireFormatGemini); !supported || !extended {
		t.Fatal("tool stream rejected", supported, extended)
	}
}

func TestBoundedStreamOccurrences(t *testing.T) {
	tr := Turn{}
	original, _ := domain.NewSecretText("synthetic")
	tok, err := tr.Mint(t.Context(), domain.Value{Type: domain.EntityTypePersonName, Category: domain.CategoryPII, Original: original})
	if err != nil {
		t.Fatal(err)
	}
	frame := fmt.Sprintf("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":%q}}]}\n\n", tok)
	r := protocol.NewWireStream(t.Context(), strings.NewReader(strings.Repeat(frame, 600)), domain.WireFormatOpenAIChat, &tr, 1<<20)
	out, err := io.ReadAll(r)
	if err != nil || strings.Count(string(out), "synthetic") != 600 || len(r.ConfirmedOccurrences()) != 512 || !r.Incomplete() {
		t.Fatal("unbounded or interrupted restoration", err, len(r.ConfirmedOccurrences()))
	}
}

func TestStreamNeedsProviderCompletion(t *testing.T) {
	ends := map[domain.WireFormat]string{
		domain.WireFormatOpenAIChat:      "data: [DONE]\n\n",
		domain.WireFormatOpenAIResponses: "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"synthetic\",\"output\":[]}}\n\n",
		domain.WireFormatClaude:          "data: {\"type\":\"message_start\",\"message\":{\"id\":\"synthetic\"}}\n\ndata: {\"type\":\"message_stop\"}\n\n",
		domain.WireFormatGemini:          "data: {\"candidates\":[{\"index\":0,\"finishReason\":\"STOP\"}]}\n\n",
	}
	for f, end := range ends {
		for _, finished := range []bool{false, true} {
			raw := wireDelta(f, 0, "synthetic")
			if finished {
				raw += end
			}
			r := protocol.NewWireStream(t.Context(), strings.NewReader(raw), f, &Turn{}, 65536)
			out, err := io.ReadAll(r)
			if err != nil || string(out) != raw || r.Incomplete() == finished {
				t.Fatalf("%s, finished %t, incomplete %t, err %v", f, finished, r.Incomplete(), err)
			}
		}
	}
}

func TestUnknownMarkerAndConfirmedFrames(t *testing.T) {
	tr := Turn{}
	secret, _ := domain.NewSecretText("synthetic")
	tok, err := tr.Mint(t.Context(), domain.Value{Type: domain.EntityTypePersonName, Category: domain.CategoryPII, Original: secret})
	if err != nil {
		t.Fatal(err)
	}
	unknown := "[dlp:domain:XXXXXXXX]"
	f := domain.WireFormatOpenAIChat
	before := wireDelta(f, 0, string(tok)+" "+unknown)
	pending := wireDelta(f, 0, string(tok[:4]))
	r := protocol.NewWireStream(t.Context(), io.MultiReader(strings.NewReader(before+pending), iotest.ErrReader(io.ErrUnexpectedEOF)), f, &tr, 65536)
	out, err := io.ReadAll(r)
	want := wireDelta(f, 0, "synthetic "+unknown)
	if err != io.ErrUnexpectedEOF || string(out) != want+pending || len(r.ConfirmedThrough(len(want)-1)) != 0 || len(r.ConfirmedThrough(len(want))) != 1 || !r.Incomplete() {
		t.Fatalf("confirmed prefix: %v %q", err, out)
	}
}
