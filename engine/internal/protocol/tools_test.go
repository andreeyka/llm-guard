package protocol

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

func TestToolChoiceAndSearchHistory(t *testing.T) {
	const email = "ada@lab.test"
	cases := []struct {
		format domain.WireFormat
		body   string
		count  int
	}{
		{domain.WireFormatOpenAIChat, `{"messages":[{"role":"user","content":"ada@lab.test"}],"tools":[{"type":"function","function":{"name":"search_fixture"}}],"tool_choice":"auto","stream":true}`, 1},
		{domain.WireFormatOpenAIChat, `{"messages":[{"role":"assistant","tool_calls":[{"id":"s1","type":"custom","custom":{"name":"search_fixture","input":"ada@lab.test"}}]}],"tools":[{"type":"custom","custom":{"name":"search_fixture"}}],"tool_choice":{"type":"custom","custom":{"name":"search_fixture"}},"stream":true}`, 1},
		{domain.WireFormatOpenAIResponses, `{"input":[{"role":"user","content":"ada@lab.test"},{"type":"web_search_call","id":"synthetic","status":"completed","action":{"type":"search","query":"ada@lab.test","queries":["ada@lab.test"]}}],"tools":[{"type":"web_search"}],"tool_choice":{"type":"web_search"},"stream":true}`, 3},
		{domain.WireFormatOpenAIResponses, `{"input":[{"type":"function_call","name":"synthetic","call_id":"s1","arguments":"{\"to\":\"ada@lab.test\"}","action":{}}],"stream":true}`, 1},
	}
	cases = append(cases, cases[2])
	cases[4].body = strings.ReplaceAll(cases[4].body, "web_search", "fixture_hosted")

	for _, tc := range cases {
		doc, err := PrepareRequestDocument([]byte(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		ok, _ := doc.MaskedStreamSupport(tc.format)
		if !ok {
			t.Errorf("rejected valid %s request", tc.format)
		}
		got, err := doc.RedactFields(tc.format, func(f Field) ([]domain.BodyEdit, error) {
			i := strings.Index(f.Text, email)
			if i < 0 {
				return nil, nil
			}
			return []domain.BodyEdit{{Start: i, End: i + len(email), Replacement: "synthetic_marker"}}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		out, err := ApplyBodyEdits(doc.Body, got.Edits)
		if err != nil || len(got.Edits) != tc.count || bytes.Contains(out, []byte(email)) {
			t.Errorf("%s remaining data %s %v", tc.format, out, err)
		}
	}
}

type syntheticResolver struct{}

func (syntheticResolver) Resolve(_ context.Context, token domain.Placeholder) (domain.SecretText, bool, error) {
	if token != "[dlp:domain:XXXXXXXX]" {
		return domain.SecretText{}, false, nil
	}
	v, err := domain.NewSecretText("lab.test")
	return v, true, err
}

func TestHostedAndCustomReplies(t *testing.T) {
	for _, tc := range []struct {
		f    domain.WireFormat
		body string
	}{
		{domain.WireFormatOpenAIChat, `{"choices":[{"message":{"tool_calls":[{"type":"custom","custom":{"name":"synthetic","input":"[dlp:domain:XXXXXXXX]"}}]}}]}`},
		{domain.WireFormatOpenAIResponses, `{"output":[{"type":"web_search_call","action":{"type":"search","queries":["[dlp:domain:XXXXXXXX]"]}}]}`},
	} {
		got, hits, err := DemaskObserved(t.Context(), []byte(tc.body), tc.f, syntheticResolver{})
		if err != nil || len(hits) != 1 || string(got) != strings.ReplaceAll(tc.body, "[dlp:domain:XXXXXXXX]", "lab.test") {
			t.Fatal(tc.f, string(got), hits, err)
		}
	}
	frame := func(input string) string {
		return fmt.Sprintf("data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"custom\":{\"input\":%q}}]}}]}\n\n", input)
	}
	r := NewWireStream(t.Context(), strings.NewReader(frame("[dlp:dom")+frame("ain:XXXXXXXX]")+"data: [DONE]\n\n"), domain.WireFormatOpenAIChat, syntheticResolver{}, 65536)
	got, err := io.ReadAll(r)
	if err != nil || r.Incomplete() || len(r.ConfirmedOccurrences()) != 1 || string(got) != frame("lab.test")+frame("")+"data: [DONE]\n\n" {
		t.Fatal(string(got), err)
	}
}

type repeatedOriginal struct{ value domain.SecretText }

func (r repeatedOriginal) Resolve(context.Context, domain.Placeholder) (domain.SecretText, bool, error) {
	return r.value, true, nil
}

func TestResponsesJSONStreamRestoresEscapedValues(t *testing.T) {
	value, err := domain.NewSecretText("a\"b\\c\n")
	if err != nil {
		t.Fatal(err)
	}
	delta := func(text string) string {
		return fmt.Sprintf("data: {\"type\":\"response.output_text.delta\",\"item_id\":\"item\",\"delta\":%q}\n\n", text)
	}
	done := func(text string) string {
		return fmt.Sprintf("data: {\"type\":\"response.output_text.done\",\"item_id\":\"item\",\"text\":%q}\n\n", text)
	}
	complete := "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp\",\"status\":\"completed\"}}\n\n"
	const marker = "[dlp:domain:XXXXXXXX]"
	src := delta("{\"value\":\""+marker[:10]) + delta(marker[10:]+"\"}") + done("{\"value\":\""+marker+"\"}") + complete
	escaped := "a\\\"b\\\\c\\n"
	want := delta("{\"value\":\""+escaped) + delta("\"}") + done("{\"value\":\""+escaped+"\"}") + complete
	stream := NewResponsesJSONStream(t.Context(), strings.NewReader(src), repeatedOriginal{value}, 65536)
	got, err := io.ReadAll(stream)
	if err != nil || stream.Incomplete() || len(stream.ConfirmedOccurrences()) != 2 || string(got) != want {
		t.Fatalf("response = %q, incomplete=%t, error=%v", got, stream.Incomplete(), err)
	}
}

func TestExpandedFrameBudget(t *testing.T) {
	value, err := domain.NewSecretText(strings.Repeat("s", 1024))
	if err != nil {
		t.Fatal(err)
	}
	frame := "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"[dlp:domain:XXXXXXXX] [dlp:domain:XXXXXXXX]\"}}]}\n\ndata: [DONE]\n\n"
	r := NewWireStream(t.Context(), strings.NewReader(frame), domain.WireFormatOpenAIChat, repeatedOriginal{value}, 1024)
	out, err := io.ReadAll(r)
	if err != nil || string(out) != frame || !r.Incomplete() || len(r.ConfirmedOccurrences()) != 0 {
		t.Fatalf("oversized expanded frame, %d bytes %v", len(out), err)
	}
}
