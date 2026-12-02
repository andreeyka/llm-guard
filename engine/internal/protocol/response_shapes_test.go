package protocol

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/payload"
)

const responseMarker = "[dlp:domain:XXXXXXXX]"

// Adapt only the envelope; the conversation objects remain exactly the same.
func responseFixture(t *testing.T, format domain.WireFormat, request string) string {
	t.Helper()
	var root map[string]json.RawMessage
	if err := json.Unmarshal([]byte(request), &root); err != nil {
		t.Fatal(err)
	}
	var out any
	switch format {
	case domain.WireFormatOpenAIResponses:
		out = map[string]any{"output": root["input"]}
	case domain.WireFormatOpenAIChat, domain.WireFormatClaude:
		var messages []map[string]json.RawMessage
		if err := json.Unmarshal(root["messages"], &messages); err != nil {
			t.Fatal(err)
		}
		if format == domain.WireFormatOpenAIChat {
			out = map[string]any{"choices": []any{map[string]any{"message": messages[0]}}}
		} else {
			out = map[string]any{"content": messages[0]["content"]}
		}
	case domain.WireFormatGemini:
		var contents []json.RawMessage
		if err := json.Unmarshal(root["contents"], &contents); err != nil {
			t.Fatal(err)
		}
		out = map[string]any{"candidates": []any{map[string]any{"content": contents[0]}}}
	}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestResponseParityWithRequestRegistry(t *testing.T) {
	check := func(format domain.WireFormat, name string, f fixture) {
		for _, pair := range []struct {
			replacement, original string
			resolver              payload.Resolver
		}{
			{responseMarker, "lab.test", syntheticResolver{}},
			{"lori.test", "source", testAliases{"lori.test": domain.EntityTypeDomainName}},
		} {
			t.Run(string(format)+"/"+name+"/"+pair.replacement, func(t *testing.T) {
				// Exercise real request traversal before adapting to a response.
				request := strings.ReplaceAll(f.body, "@@", secret)
				doc, err := PrepareRequestDocument([]byte(request))
				if err != nil {
					t.Fatal(err)
				}
				result, err := doc.RedactFields(format, func(f Field) ([]domain.BodyEdit, error) {
					var edits []domain.BodyEdit
					for at := 0; ; {
						n := strings.Index(f.Text[at:], secret)
						if n < 0 {
							break
						}
						start := at + n
						edits = append(edits, domain.BodyEdit{Start: start, End: start + len(secret), Replacement: pair.replacement})
						at = start + len(secret)
					}
					return edits, nil
				})
				if err != nil {
					t.Fatal(err)
				}
				masked, err := ApplyBodyEdits(doc.Body, result.Edits)
				if err != nil {
					t.Fatal(err)
				}
				body := responseFixture(t, format, string(masked))
				got, hits, err := DemaskObserved(t.Context(), []byte(body), format, pair.resolver)
				want := strings.ReplaceAll(body, pair.replacement, pair.original)
				if err != nil || string(got) != want || len(hits) != strings.Count(body, pair.replacement) {
					t.Fatalf("got %s (%d hits), error %v; want %s", got, len(hits), err, want)
				}
				checkResponseStreamParity(t, format, body, pair.resolver, pair.replacement, pair.original)
			})
		}
	}
	for format, fixtures := range registryFixtures {
		for name, f := range fixtures {
			check(format, "part/"+name, f)
		}
	}
	for name, f := range geminiFixtures {
		check(domain.WireFormatGemini, name, f)
	}
	for name, f := range responsesItemFixtures {
		check(domain.WireFormatOpenAIResponses, "item/"+name, f)
	}
	messageMembers := map[string]string{
		"role": `"assistant"`, "content": `"@@"`, "name": `"@@"`, "refusal": `"@@"`,
		"function_call": `{"name":"f","arguments":"{\"a\":\"@@\"}"}`,
		"tool_calls":    `[{"type":"function","function":{"name":"f","arguments":"{\"a\":\"@@\"}"}}]`,
		"tool_call_id":  `"c"`, "audio": `{"id":"a"}`,
	}
	for member := range chatMessageShape {
		value, ok := messageMembers[member]
		if !ok {
			t.Errorf("Chat member %q has no parity fixture", member)
			continue
		}
		check(domain.WireFormatOpenAIChat, "message/"+member, fixture{body: `{"messages":[{"` + member + `":` + value + `}]}`})
	}
	toolCalls := map[string]string{
		"function": `{"type":"function","id":"c","function":{"name":"f","arguments":"{\"a\":\"@@\"}"}}`,
		"custom":   `{"type":"custom","id":"c","custom":{"name":"f","input":"@@"}}`,
	}
	for typ := range chatToolCalls {
		call, ok := toolCalls[typ]
		if !ok {
			t.Errorf("Chat tool call %q has no parity fixture", typ)
			continue
		}
		check(domain.WireFormatOpenAIChat, "tool_call/"+typ, fixture{body: `{"messages":[{"tool_calls":[` + call + `]}]}`})
	}
}

func checkResponseStreamParity(t *testing.T, format domain.WireFormat, body string, resolver payload.Resolver, replacement, original string) {
	t.Helper()
	if format == domain.WireFormatOpenAIChat {
		return
	} // Chat streams fragments, covered by the lane tests.
	var frames []string
	switch format {
	case domain.WireFormatOpenAIResponses:
		frames = []string{`{"type":"response.completed","response":{"id":"r",` + body[1:] + `}`}
	case domain.WireFormatGemini:
		frames = []string{body, `{"candidates":[{"finishReason":"STOP"}]}`}
	case domain.WireFormatClaude:
		var root struct{ Content []json.RawMessage }
		if err := json.Unmarshal([]byte(body), &root); err != nil {
			t.Fatal(err)
		}
		frames = append(frames, `{"type":"message_start","message":{"id":"m"}}`)
		for i, part := range root.Content {
			frames = append(frames, fmt.Sprintf(`{"type":"content_block_start","index":%d,"content_block":%s}`, i, part), fmt.Sprintf(`{"type":"content_block_stop","index":%d}`, i))
		}
		frames = append(frames, `{"type":"message_stop"}`)
	}
	s := NewPushStream(t.Context(), format, resolver, StreamOptions{MaxPendingBytes: 65536, MaxPendingFrames: 100})
	var raw strings.Builder
	for _, f := range frames {
		raw.WriteString("data: " + f + "\n\n")
	}
	s.Feed(t.Context(), []byte(raw.String()))
	s.End(t.Context(), io.EOF)
	got := string(bytes.Join(s.Take(), nil))
	if s.PassThrough() || got != strings.ReplaceAll(raw.String(), replacement, original) || len(s.Restored()) != strings.Count(body, replacement) {
		t.Fatalf("stream parity: %s; hits %v; error %v", got, s.Restored(), s.Cause())
	}
}

func TestResponseMutableKeysAndStructures(t *testing.T) {
	body := `{"output":[{"type":"mcp_call","arguments":"{\"[dlp:domain:XXXXXXXX]\":\"[dlp:domain:XXXXXXXX]\",\"lon\":-20.5678,\"lat\":10.1234}"}]}`
	got, hits, err := DemaskObserved(t.Context(), []byte(body), domain.WireFormatOpenAIResponses, streamArgumentsResolver{})
	want := `{"output":[{"type":"mcp_call","arguments":"{\"lab.test\":\"lab.test\",\"lon\":37.6173,\"lat\":55.7558}"}]}`
	if err != nil || string(got) != want || len(hits) != 4 {
		t.Fatalf("%s, hits %v, error %v", got, hits, err)
	}
	paths := []string{"/output/0/arguments/" + responseMarker + "/~key", "/output/0/arguments/" + responseMarker, "/output/0/arguments/lon", "/output/0/arguments/lat"}
	originals := []string{"lab.test", "lab.test", "37.6173", "55.7558"}
	for i, h := range hits {
		if h.Path != paths[i] || h.Original.Reveal() != originals[i] {
			t.Errorf("hit %d: %+v", i, h)
		}
	}
}

func TestBufferedResponseRestoresAllShapes(t *testing.T) {
	for format, bodies := range map[domain.WireFormat][]string{
		domain.WireFormatOpenAIChat:      {`{"choices":[{"message":{"refusal":"@@","function_call":{"name":"f","arguments":"{\"@@\":\"@@\"}"},"extension":{"@@":"@@"}}}]}`},
		domain.WireFormatOpenAIResponses: {`{"output":[{"type":"future_type","signature":"@@","@@":"@@"}]}`, `{"output":[{"type":"message","content":[{"type":"future_part","text":"@@"}]}]}`},
		domain.WireFormatClaude:          {`{"content":[{"type":"future_part","text":"@@"}]}`, `{"content":[{"type":"document","source":{"type":"future_source","text":"@@"}}]}`},
		domain.WireFormatGemini:          {`{"candidates":[{"content":{"parts":[{"future_part":{"@@":"@@"}}]}}]}`},
	} {
		for i, body := range bodies {
			t.Run(fmt.Sprintf("%s/%d", format, i), func(t *testing.T) {
				body = strings.ReplaceAll(body, "@@", responseMarker)
				got, hits, err := DemaskObserved(t.Context(), []byte(body), format, syntheticResolver{})
				if err != nil || string(got) != strings.ReplaceAll(body, responseMarker, "lab.test") {
					t.Fatalf("%s: %v", got, err)
				}
				for _, h := range hits {
					if h.Path == "" || h.Original.Reveal() != "lab.test" {
						t.Errorf("invalid metadata: %+v", h)
					}
				}
			})
		}
	}
}

func TestSignedBlocksAreNotRestored(t *testing.T) {
	for format, bodies := range map[domain.WireFormat][]string{
		domain.WireFormatClaude:          {`{"content":[{"type":"thinking","thinking":"@@","signature":"c2ln"}]}`, `{"content":[{"type":"redacted_thinking","data":"@@"}]}`},
		domain.WireFormatGemini:          {`{"candidates":[{"content":{"parts":[{"text":"@@","thought":true}]}}]}`, `{"candidates":[{"content":{"parts":[{"text":"@@","thoughtSignature":"c2ln"}]}}]}`},
		domain.WireFormatOpenAIResponses: {`{"id":"@@","model":"@@","usage":{"x":"@@"},"output":[{"type":"reasoning","id":"@@","encrypted_content":"@@"}]}`},
	} {
		for _, body := range bodies {
			body = strings.ReplaceAll(body, "@@", responseMarker)
			got, hits, err := DemaskObserved(t.Context(), []byte(body), format, syntheticResolver{})
			if err != nil || string(got) != body || len(hits) != 0 {
				t.Errorf("%s: %s, hits %v, error %v", format, got, hits, err)
			}
		}
	}
}

func TestStreamDeltaFamiliesRestore(t *testing.T) {
	for _, tc := range []struct {
		name, member string
		json         bool
	}{
		{"output_text", "text", false}, {"refusal", "refusal", false}, {"reasoning_text", "text", false}, {"reasoning_summary_text", "text", false},
		{"function_call_arguments", "arguments", true}, {"mcp_call_arguments", "arguments", true}, {"custom_tool_call_input", "input", false}, {"code_interpreter_call_code", "code", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := responseMarker
			if tc.json {
				text = `{"host":"` + text + `"}`
			}
			cut := strings.Index(text, "domain") + 3
			frame := func(op, key, value string) string {
				return fmt.Sprintf("data: {\"type\":\"response.%s.%s\",\"item_id\":\"i\",%q:%q}\n\n", tc.name, op, key, value)
			}
			input := frame("delta", "delta", text[:cut]) + frame("delta", "delta", text[cut:]) + frame("done", tc.member, text) + "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"r\",\"status\":\"completed\",\"output\":[]}}\n\n"
			s := NewPushStream(t.Context(), domain.WireFormatOpenAIResponses, syntheticResolver{}, StreamOptions{MaxPendingBytes: 65536, MaxPendingFrames: 100})
			s.Feed(t.Context(), []byte(input))
			s.End(t.Context(), io.EOF)
			out := bytes.Join(s.Take(), nil)
			if s.PassThrough() || !bytes.Contains(out, []byte("lab.test")) || len(s.Restored()) != 2 {
				t.Fatalf("output %s, hits %v, cause %v", out, s.Restored(), s.Cause())
			}
			for i, h := range s.Restored() {
				wantPath := "/delta"
				if i == 1 {
					wantPath = "/" + tc.member
				}
				if tc.json {
					wantPath += "/host"
				}
				wantParts := 2
				if i == 1 {
					wantParts = 1
				}
				if h.Path != wantPath || h.Original.Reveal() != "lab.test" || len(h.SourceParts) != wantParts {
					t.Errorf("hit %d: %+v, want path %s and %d parts", i, h, wantPath, wantParts)
				}
				var source strings.Builder
				for _, p := range h.SourceParts {
					source.WriteString(input[p.Start:p.End])
				}
				if source.String() != responseMarker {
					t.Errorf("source %q", source.String())
				}
			}
		})
	}
	for _, member := range []string{"refusal", "function_call"} {
		t.Run("chat/"+member, func(t *testing.T) {
			text := responseMarker
			if member == "function_call" {
				text = `{"host":"` + text + `"}`
			}
			frame := func(piece string) string {
				v := fmt.Sprintf("%q", piece)
				if member == "function_call" {
					v = `{"arguments":` + v + `}`
				}
				return `data: {"choices":[{"index":0,"delta":{"` + member + `":` + v + `}}]}` + "\n\n"
			}
			cut := strings.Index(text, "domain") + 3
			s := NewPushStream(t.Context(), domain.WireFormatOpenAIChat, syntheticResolver{}, StreamOptions{MaxPendingBytes: 65536, MaxPendingFrames: 100})
			s.Feed(t.Context(), []byte(frame(text[:cut])+frame(text[cut:])+"data: [DONE]\n\n"))
			s.End(t.Context(), io.EOF)
			out := bytes.Join(s.Take(), nil)
			if s.PassThrough() || !bytes.Contains(out, []byte("lab.test")) || len(s.Restored()) != 1 {
				t.Fatalf("output %s, cause %v", out, s.Cause())
			}
		})
	}
}

func TestStreamCompleteShapes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		format domain.WireFormat
		frames []string
		paths  []string
	}{
		{"responses item", domain.WireFormatOpenAIResponses, []string{
			`{"type":"response.output_item.added","item":{"type":"mcp_call","arguments":"","output":"@@"}}`,
			`{"type":"response.output_item.done","item":{"type":"mcp_call","arguments":"{\"host\":\"@@\"}"}}`,
			`{"type":"response.completed","response":{"id":"r","status":"completed","output":[{"type":"message","content":[{"type":"refusal","refusal":"@@"}]}]}}`,
		}, []string{"/item/output", "/item/arguments/host", "/response/output/0/content/0/refusal"}},
		{"responses part", domain.WireFormatOpenAIResponses, []string{
			`{"type":"response.content_part.done","part":{"type":"refusal","refusal":"@@"}}`,
			`{"type":"response.completed","response":{"id":"r","output":[]}}`,
		}, []string{"/part/refusal"}},
		{"claude", domain.WireFormatClaude, []string{
			`{"type":"message_start","message":{"id":"m"}}`,
			`{"type":"content_block_start","index":0,"content_block":{"type":"server_tool_use","name":"f","input":{"host":"@@"}}}`,
			`{"type":"content_block_stop","index":0}`,
			`{"type":"content_block_start","index":1,"content_block":{"type":"mcp_tool_use","name":"f","input":{"host":"@@"}}}`,
			`{"type":"content_block_stop","index":1}`,
			`{"type":"message_stop"}`,
		}, []string{"/content_block/input/host", "/content_block/input/host"}},
		{"gemini", domain.WireFormatGemini, []string{
			`{"candidates":[{"content":{"parts":[{"executableCode":{"code":"@@"}},{"codeExecutionResult":{"output":"@@"}}]},"finishReason":"STOP"}]}`,
		}, []string{"/candidates/0/content/parts/0/executableCode/code", "/candidates/0/content/parts/1/codeExecutionResult/output"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var input strings.Builder
			for _, f := range tc.frames {
				input.WriteString("data: " + strings.ReplaceAll(f, "@@", responseMarker) + "\n\n")
			}
			s := NewPushStream(t.Context(), tc.format, syntheticResolver{}, StreamOptions{MaxPendingBytes: 65536, MaxPendingFrames: 100})
			s.Feed(t.Context(), []byte(input.String()))
			s.End(t.Context(), io.EOF)
			out := bytes.Join(s.Take(), nil)
			if s.PassThrough() || bytes.Contains(out, []byte(responseMarker)) || len(s.Restored()) != len(tc.paths) {
				t.Fatalf("output %s, hits %v, error %v", out, s.Restored(), s.Cause())
			}
			for i, h := range s.Restored() {
				if h.Path != tc.paths[i] || h.Original.Reveal() != "lab.test" || len(h.SourceParts) != 1 {
					t.Errorf("hit %d: %+v, want path %s", i, h, tc.paths[i])
				}
			}
		})
	}
}

func TestResponseUnexpectedKinds(t *testing.T) {
	// Declared immutable/opaque positions and malformed text containers cannot
	// receive request replacements. Unknown members still restore, regardless of name.
	body := `{"output":[{"type":"message","role":"@@","id":{"x":"@@"},"content":{}},{"type":"reasoning","encrypted_content":{"x":"@@"},"summary":[]},{"type":"message","content":[{"type":"output_text","text":{"x":"@@"}}],"signature":"@@"}]}`
	body = strings.ReplaceAll(body, "@@", responseMarker)
	got, hits, err := DemaskObserved(t.Context(), []byte(body), domain.WireFormatOpenAIResponses, syntheticResolver{})
	if err != nil || len(hits) != 1 || hits[0].Path != "/output/2/signature" || strings.Count(string(got), responseMarker) != 4 {
		t.Fatalf("%s, hits %v, error %v", got, hits, err)
	}
	for _, args := range []string{`not json`, `[]`, `{"x":`} {
		body := fmt.Sprintf(`{"output":[{"type":"mcp_call","arguments":%q}]}`, args)
		if got, _, err := DemaskObserved(t.Context(), []byte(body), domain.WireFormatOpenAIResponses, syntheticResolver{}); err == nil || got != nil {
			t.Fatalf("malformed encoded arguments accepted: %s", got)
		}
	}
}

func TestResponseJSONPartStartsEmpty(t *testing.T) {
	input := "data: " + `{"type":"response.content_part.added","part":{"type":"output_text","text":""}}` + "\n\n" +
		"data: " + `{"type":"response.content_part.done","part":{"type":"output_text","text":"{\"host\":\"[dlp:domain:XXXXXXXX]\"}"}}` + "\n\n" +
		"data: " + `{"type":"response.completed","response":{"id":"r","output":[]}}` + "\n\n"
	s := NewPushStream(t.Context(), domain.WireFormatOpenAIResponses, syntheticResolver{}, StreamOptions{MaxPendingBytes: 65536, MaxPendingFrames: 100, JSONOutput: true})
	s.Feed(t.Context(), []byte(input))
	s.End(t.Context(), io.EOF)
	out := bytes.Join(s.Take(), nil)
	if s.PassThrough() || len(s.Restored()) != 1 || !bytes.Contains(out, []byte("lab.test")) {
		t.Fatalf("%s, cause %v", out, s.Cause())
	}
}

func TestResponseSchemasReuseImmutableKinds(t *testing.T) {
	body := `{"output":[{"type":"mcp_list_tools","tools":[{"name":"f","input_schema":{"$ref":"@@","properties":{"@@":{"type":"string","default":{"@@":"@@"},"const":"@@","enum":["@@"]}}}}]},{"type":"additional_tools","tools":[{"type":"namespace","name":"n","tools":[{"type":"function","name":"f","parameters":{"description":"@@"},"authorization":"@@"}]}]}]}`
	body = strings.ReplaceAll(body, "@@", responseMarker)
	got, hits, err := DemaskObserved(t.Context(), []byte(body), domain.WireFormatOpenAIResponses, syntheticResolver{})
	if err != nil || len(hits) != 6 || strings.Count(string(got), responseMarker) != 2 {
		t.Fatalf("schema or conversation credential mismatch: %s, hits %v, error %v", got, hits, err)
	}
	if hits[0].Path != "/output/0/tools/0/input_schema/properties/"+responseMarker+"/default/"+responseMarker+"/~key" {
		t.Errorf("key path: %s", hits[0].Path)
	}
}

func TestResponseEmptyJSONOutput(t *testing.T) {
	body := `{"text":{"format":{"type":"json_schema"}},"output":[{"type":"message","content":[{"type":"output_text","text":""},{"type":"output_text","text":"{\"host\":\"[dlp:domain:XXXXXXXX]\"}"}]}]}`
	got, hits, err := DemaskObserved(t.Context(), []byte(body), domain.WireFormatOpenAIResponses, syntheticResolver{})
	if err != nil || string(got) != strings.ReplaceAll(body, responseMarker, "lab.test") || len(hits) != 1 {
		t.Errorf("buffer: %s, hits %v, error %v", got, hits, err)
	}
	for _, empty := range []string{
		`{"type":"response.output_text.done","item_id":"i","text":""}`,
		`{"type":"response.content_part.done","part":{"type":"output_text","text":""}}`,
		`{"type":"response.output_item.done","item":{"type":"message","content":[{"type":"output_text","text":""}]}}`,
	} {
		t.Run(empty, func(t *testing.T) {
			input := "data: " + `{"type":"response.output_text.delta","item_id":"i","delta":""}` + "\n\n" +
				"data: " + empty + "\n\n" +
				"data: " + `{"type":"response.output_text.delta","item_id":"next","delta":"{\"host\":\"[dlp:domain:XXXXXXXX]\"}"}` + "\n\n" +
				"data: " + `{"type":"response.output_text.done","item_id":"next","text":"{\"host\":\"[dlp:domain:XXXXXXXX]\"}"}` + "\n\n" +
				"data: " + `{"type":"response.completed","response":{"id":"r","output":[]}}` + "\n\n"
			s := NewPushStream(t.Context(), domain.WireFormatOpenAIResponses, syntheticResolver{}, StreamOptions{MaxPendingBytes: 65536, MaxPendingFrames: 100, JSONOutput: true})
			s.Feed(t.Context(), []byte(input))
			s.End(t.Context(), io.EOF)
			got := string(bytes.Join(s.Take(), nil))
			if s.PassThrough() || got != strings.ReplaceAll(input, responseMarker, "lab.test") || len(s.Restored()) != 2 {
				t.Fatalf("stream: %s, hits %v, cause %v", got, s.Restored(), s.Cause())
			}
		})
	}
}

func TestResponseNullJSONOutput(t *testing.T) {
	body := `{"text":{"format":{"type":"json_schema"}},"output":[{"type":"message","content":[{"type":"output_text","text":null},{"type":"output_text"}]}]}`
	got, hits, err := DemaskObserved(t.Context(), []byte(body), domain.WireFormatOpenAIResponses, syntheticResolver{})
	if err != nil || string(got) != body || len(hits) != 0 {
		t.Fatalf("absent optional text: %s, hits %v, error %v", got, hits, err)
	}
}

func TestResponseStreamAnnotationsParity(t *testing.T) {
	for _, tc := range []struct {
		name           string
		format         domain.WireFormat
		buffer, stream string
		paths          []string
	}{
		{"claude citations", domain.WireFormatClaude,
			`{"content":[{"type":"text","text":"","citations":[{"cited_text":"@@","document_title":"@@","url":"KEEP","encrypted_index":"KEEP","extension":"@@"}]}]}`,
			"data: " + `{"type":"message_start","message":{"id":"m"}}` + "\n\n" +
				"data: " + `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}` + "\n\n" +
				"data: " + `{"type":"content_block_delta","index":0,"delta":{"type":"citations_delta","citation":{"cited_text":"@@","document_title":"@@","url":"KEEP","encrypted_index":"KEEP","extension":"@@"}}}` + "\n\n" +
				"data: " + `{"type":"content_block_stop","index":0}` + "\n\n" +
				"data: " + `{"type":"message_stop"}` + "\n\n",
			[]string{"/delta/citation/cited_text", "/delta/citation/document_title", "/delta/citation/extension"}},
		{"responses annotations", domain.WireFormatOpenAIResponses,
			`{"output":[{"type":"message","content":[{"type":"output_text","text":"","annotations":[{"type":"url_citation","url":"https://@@/","title":"@@","@@":"@@"}]}]}]}`,
			"data: " + `{"type":"response.output_text.annotation.added","item_id":"i","output_index":0,"content_index":0,"annotation_index":0,"annotation":{"type":"url_citation","url":"https://@@/","title":"@@","@@":"@@"}}` + "\n\n" +
				"data: " + `{"type":"response.completed","response":{"id":"r","output":[]}}` + "\n\n",
			[]string{"/annotation/url", "/annotation/title", "/annotation/@@/~key", "/annotation/@@"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, pair := range []struct {
				form, original string
				resolver       payload.Resolver
			}{
				{responseMarker, "lab.test", syntheticResolver{}},
				{"lori.test", "source", testAliases{"lori.test": domain.EntityTypeDomainName}},
			} {
				input := strings.ReplaceAll(strings.ReplaceAll(tc.buffer, "@@", pair.form), "KEEP", pair.form)
				want := strings.ReplaceAll(strings.ReplaceAll(tc.buffer, "@@", pair.original), "KEEP", pair.form)
				got, hits, err := DemaskObserved(t.Context(), []byte(input), tc.format, pair.resolver)
				if err != nil || string(got) != want || len(hits) != len(tc.paths) {
					t.Fatalf("buffer: %s, hits %v, error %v", got, hits, err)
				}
				input = strings.ReplaceAll(strings.ReplaceAll(tc.stream, "@@", pair.form), "KEEP", pair.form)
				want = strings.ReplaceAll(strings.ReplaceAll(tc.stream, "@@", pair.original), "KEEP", pair.form)
				s := NewPushStream(t.Context(), tc.format, pair.resolver, StreamOptions{MaxPendingBytes: 65536, MaxPendingFrames: 100})
				s.Feed(t.Context(), []byte(input))
				s.End(t.Context(), io.EOF)
				output := string(bytes.Join(s.Take(), nil))
				if s.PassThrough() || output != want || len(s.Restored()) != len(tc.paths) {
					t.Fatalf("stream: %s, hits %v, cause %v", output, s.Restored(), s.Cause())
				}
				for i, h := range s.Restored() {
					if h.Path != strings.ReplaceAll(tc.paths[i], "@@", pair.form) || h.Original.Reveal() != pair.original || len(h.SourceParts) != 1 {
						t.Errorf("metadata: %+v", h)
					}
				}
			}
		})
	}
}

func TestResponseChatAudioTranscript(t *testing.T) {
	body := `{"choices":[{"message":{"audio":{"id":"KEEP","data":"KEEP","expires_at":42,"transcript":"@@"}}}]}`
	input := strings.ReplaceAll(strings.ReplaceAll(body, "@@", responseMarker), "KEEP", responseMarker)
	want := strings.ReplaceAll(strings.ReplaceAll(body, "@@", "lab.test"), "KEEP", responseMarker)
	got, hits, err := DemaskObserved(t.Context(), []byte(input), domain.WireFormatOpenAIChat, syntheticResolver{})
	if err != nil || string(got) != want || len(hits) != 1 {
		t.Errorf("buffer: %s, hits %v, error %v", got, hits, err)
	}
	frame := func(piece string) string {
		return fmt.Sprintf("data: {\"choices\":[{\"index\":0,\"delta\":{\"audio\":{\"id\":%q,\"data\":%q,\"transcript\":%q}}}]}\n\n", responseMarker, responseMarker, piece)
	}
	s := NewPushStream(t.Context(), domain.WireFormatOpenAIChat, syntheticResolver{}, StreamOptions{MaxPendingBytes: 65536, MaxPendingFrames: 100})
	s.Feed(t.Context(), []byte(frame("[dlp:dom")+frame("ain:XXXXXXXX]")+"data: [DONE]\n\n"))
	s.End(t.Context(), io.EOF)
	output := string(bytes.Join(s.Take(), nil))
	if s.PassThrough() || !strings.Contains(output, "lab.test") || len(s.Restored()) != 1 || strings.Count(output, responseMarker) != 4 {
		t.Fatalf("stream: %s, hits %v, error %v", output, s.Restored(), s.Cause())
	}
	h := s.Restored()[0]
	if h.Path != "/choices/0/delta/audio/transcript" || h.Original.Reveal() != "lab.test" || len(h.SourceParts) != 2 {
		t.Errorf("metadata: %+v", h)
	}
}
