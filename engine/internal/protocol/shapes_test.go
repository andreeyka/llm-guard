package protocol

import (
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"strings"
	"testing"
)

func TestShapesReadUnlistedMembers(t *testing.T) {
	for _, tc := range []struct {
		format domain.WireFormat
		body   string
	}{
		{domain.WireFormatOpenAIChat, `{"messages":[{"role":"user","name":"@@","extra":{"name":"@@"}}]}`},
		{domain.WireFormatClaude, claudePart(`{"type":"text","text":"ok","citations":[{"cited_text":"@@"}]}`)},
		{domain.WireFormatGemini, `{"generationConfig":{"extra":"@@"}}`},
		{domain.WireFormatOpenAIResponses, respItem(`{"type":"file_search_call","results":[{"name":"@@"}]}`)},
		{domain.WireFormatOpenAIResponses, respItem(`{"type":"web_search_call","action":{"sources":[{"title":"@@"}]}}`)},
	} {
		check(t, tc.format, "shape", fixture{body: tc.body})
	}
}

func TestShapesTypedOptions(t *testing.T) {
	for _, tc := range []struct {
		format domain.WireFormat
		body   string
	}{
		{domain.WireFormatOpenAIChat, `{"temperature":"x y"}`},
		{domain.WireFormatOpenAIChat, `{"messages":[{"name":1}]}`},
		{domain.WireFormatOpenAIResponses, `{"reasoning":{"summary":"free text here"}}`},
		{domain.WireFormatOpenAIResponses, `{"tool_choice":{"type":"function","name":"a b"}}`},
		{domain.WireFormatGemini, `{"safetySettings":[{"category":"x y"}]}`},
		{domain.WireFormatOpenAIResponses, respItem(`{"type":"file_search_call","id":"a b"}`)},
	} {
		if _, _, err := walkMasked(t, tc.format, tc.body); err == nil {
			t.Errorf("accepted %s", tc.body)
		}
	}
	for _, body := range []string{`{"reasoning":{"effort":"high"}}`, `{"tool_choice":"auto"}`, `{"model":"models/gemini-2.5-pro"}`, `{"model":"ft:gpt-4o:org:custom:id"}`} {
		if _, n, err := walkMasked(t, domain.WireFormatOpenAIResponses, body); err != nil || n != 0 {
			t.Errorf("valid %s: %d %v", body, n, err)
		}
	}
}

func TestShapesSystemInstruction(t *testing.T) {
	for _, key := range []string{"systemInstruction", "system_instruction"} {
		for _, value := range []string{`"text"`, `[]`, `1`, `true`, `null`, `{}`} {
			_, _, err := walkMasked(t, domain.WireFormatGemini, `{"`+key+`":`+value+`}`)
			want := value != `null` && value != `{}`
			if (err != nil) != want {
				t.Errorf("%s %s: %v", key, value, err)
			}
		}
	}
}

func TestShapesReadStructures(t *testing.T) {
	for _, body := range []string{
		`{"toolConfig":{"retrievalConfig":{"latLng":{"latitude":12,"longitude":34}},"functionCallingConfig":{"mode":"AUTO"}}}`,
		`{"tool_config":{"retrieval_config":{"lat_lng":{"latitude":12,"longitude":34}}}}`,
		`{"extra":{"latitude":12,"longitude":34}}`,
	} {
		d, err := PrepareRequestDocument([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		_, err = d.RedactFields(domain.WireFormatGemini, func(f Field) ([]domain.BodyEdit, error) {
			if f.Structure != "" {
				count++
			}

			return nil, nil
		})
		if err != nil || count != 1 {
			t.Errorf("%s: structures %d, %v", body, count, err)
		}
	}
}

func TestShapesNestedCredentials(t *testing.T) {
	payload := `{"tools":[{"retrieval":{"externalApi":{"apiAuth":{"apiKeyConfig":{"apiKeyString":"@@"}}}}}]}`
	for _, body := range []string{`{"generateContentRequest":` + payload + `}`, `{"generate_content_request":` + payload + `}`, `{"requests":[` + payload + `]}`} {
		body = strings.ReplaceAll(body, "@@", secret)
		out, n, ok := RedactProviderCredentials(domain.WireFormatGemini, []byte(body))
		if !ok || n != 1 || strings.Contains(string(out), secret) {
			t.Errorf("credential not redacted: %s (%d %v)", out, n, ok)
		}
		if _, n, err := walkMasked(t, domain.WireFormatGemini, body); err != nil || n != 0 {
			t.Errorf("credential read: %d %v", n, err)
		}
	}
}

func TestShapesFragmentRejectsInvalidModel(t *testing.T) {
	raw := []byte(`{"model":"free text","messages":[]}`)
	handled, _ := VisitRequestFragments(t.Context(), domain.WireFormatClaude, raw, func(RequestFragment) error { return nil })
	if handled {
		t.Fatal("fragment path bypassed model validation")
	}
}

func TestShapesFunctionSyntax(t *testing.T) {
	for _, tc := range []struct {
		format domain.WireFormat
		body   string
	}{
		{domain.WireFormatOpenAIChat, `{"messages":[{"tool_calls":[{"function":{"name":"f","arguments":"{}"}}]}]}`},
		{domain.WireFormatOpenAIChat, `{"messages":[{"tool_calls":[{"type":"future","function":{"name":"f","arguments":"{}"}}]}]}`},
		{domain.WireFormatOpenAIChat, `{"messages":[{"function_call":{"name":"a@corp.test","arguments":"{}"}}]}`},
		{domain.WireFormatClaude, claudePart(`{"type":"tool_use","name":"a@corp.test","input":{}}`)},
		{domain.WireFormatGemini, geminiPartBody(`{"functionCall":{"name":"a@corp.test","args":{}}}`)},
		{domain.WireFormatOpenAIResponses, respItem(`{"type":1,"payload":"unread"}`)},
		{domain.WireFormatOpenAIResponses, respItem(`{"type":{"name":"message"},"payload":"unread"}`)},
	} {
		if _, _, err := walkMasked(t, tc.format, tc.body); err == nil {
			t.Errorf("accepted invalid function syntax: %s", tc.body)
		}
	}
}

func TestShapesUnlistedOpaqueNamesAreRead(t *testing.T) {
	for _, format := range []domain.WireFormat{domain.WireFormatOpenAIChat, domain.WireFormatClaude, domain.WireFormatGemini, domain.WireFormatOpenAIResponses} {
		body := `{"extra":{"encrypted_content":{"value":"@@","point":{"latitude":12,"longitude":34}},"nested":[{"signature":"@@"}]}}`
		body = strings.ReplaceAll(body, "@@", secret)
		doc, err := PrepareRequestDocument([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		seen := 0
		_, err = doc.RedactFields(format, func(f Field) ([]domain.BodyEdit, error) {
			if f.Text == secret || f.Structure != "" {
				seen++
			}
			return nil, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if seen != 3 {
			t.Fatalf("unlisted names bypassed rules: %d", seen)
		}
	}
}

func TestShapesFragmentMatchesFullWalk(t *testing.T) {
	for _, tc := range []struct {
		format domain.WireFormat
		body   string
	}{
		{domain.WireFormatClaude, `{"model":"m","messages":[{"role":"user","extra":{"owner":"@@"},"content":[{"type":"text","text":"@@","citations":[{"cited_text":"@@"}]}]}],"system":"@@"}`},
		{domain.WireFormatOpenAIResponses, `{"model":"m","input":[{"type":"file_search_call","results":[{"name":"@@","location":{"latitude":12,"longitude":34}}]}],"instructions":"@@"}`},
	} {
		raw := []byte(tc.body)
		doc, err := PrepareRequestDocument(raw)
		if err != nil {
			t.Fatal(err)
		}
		var full, fragments []string
		_, err = doc.RedactFields(tc.format, func(f Field) ([]domain.BodyEdit, error) { full = append(full, f.Path+"="+f.Text); return nil, nil })
		if err != nil {
			t.Fatal(err)
		}
		handled, err := VisitRequestFragments(t.Context(), tc.format, raw, func(f RequestFragment) error {
			_, err := f.RedactFields(tc.format, raw[f.Start:f.End], func(v Field) ([]domain.BodyEdit, error) {
				fragments = append(fragments, f.Path()+v.Path+"="+v.Text)
				return nil, nil
			})
			return err
		})
		if !handled || err != nil || strings.Join(full, "\n") != strings.Join(fragments, "\n") {
			t.Errorf("full %v, fragments %v, handled %v, err %v", full, fragments, handled, err)
		}
	}
}

// Each registered object shape must read unlisted members, including member
// names and structures, even when its known payload is opaque media.
func TestShapesRegistryReadsUnknownMembers(t *testing.T) {
	verify := func(format domain.WireFormat, name string, s shape) {
		t.Helper()
		body := strings.ReplaceAll(`{"@@":{"name":"@@","point":{"latitude":12,"longitude":34}}}`, "@@", secret)
		doc, err := PrepareRequestDocument([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		texts, points := 0, 0
		r := redaction{format: format, visit: func(f Field) ([]domain.BodyEdit, error) {
			if f.Text == secret {
				texts++
			}
			if f.Structure != "" {
				points++
			}
			return nil, nil
		}}
		r.object(s, doc.object, "")
		if r.err != nil || texts != 2 || points != 1 {
			t.Errorf("%s/%s: texts=%d points=%d error=%v", format, name, texts, points, r.err)
		}
	}
	for format, parts := range partRegistry {
		for name, s := range parts {
			verify(format, name, s)
		}
	}
	for name, s := range responsesItems {
		verify(domain.WireFormatOpenAIResponses, name, s)
	}
	for name, s := range documentSources {
		verify(domain.WireFormatClaude, "document/"+name, s)
	}
	for name, s := range chatToolCalls {
		verify(domain.WireFormatOpenAIChat, "tool_call/"+name, s)
	}
	for name, s := range map[string]shape{"chatMessage": chatMessageShape, "claudeMessage": claudeMessageShape, "geminiContent": geminiContent, "chatFunction": chatFunctionCall, "chatCustom": chatCustomCall, "toolConfig": geminiToolConfig, "generationConfig": generationConfig} {
		verify(domain.WireFormatOpenAIChat, name, s)
	}
}

// The auxiliary shapes are not discriminator registries, so their fixtures
// explicitly enumerate every member. Adding a member requires extending one.
func checkAuxiliaryShapeFixtures(t *testing.T) {
	t.Helper()
	cases := []struct {
		name string
		s    shape
		body string
	}{
		{"chat message", chatMessageShape, `{"role":"assistant","content":"@@","name":"@@","refusal":"@@","function_call":{"name":"f","arguments":"{}"},"tool_calls":[{"type":"function","id":"c","function":{"name":"f","arguments":"{}"}}],"tool_call_id":"c","audio":{"id":"a"}}`},
		{"claude message", claudeMessageShape, `{"role":"user","content":"@@"}`},
		{"gemini content", geminiContent, `{"role":"user","parts":[]}`},
		{"chat function", chatFunctionCall, `{"name":"f","arguments":"{\"value\":\"@@\"}"}`},
		{"chat custom", chatCustomCall, `{"name":"f","input":"@@"}`},
		{"tool config", geminiToolConfig, `{"functionCallingConfig":{"mode":"AUTO"},"function_calling_config":{"mode":"ANY"}}`},
		{"generation config", generationConfig, `{"stopSequences":["@@"],"stop_sequences":["@@"],"responseSchema":{"description":"@@"},"response_schema":{"description":"@@"},"responseJsonSchema":{"description":"@@"},"response_json_schema":{"description":"@@"},"_responseJsonSchema":{"description":"@@"},"temperature":1,"topP":1,"top_p":1,"topK":1,"top_k":1,"candidateCount":1,"candidate_count":1,"maxOutputTokens":1,"max_output_tokens":1,"seed":1,"presencePenalty":0,"presence_penalty":0,"frequencyPenalty":0,"frequency_penalty":0,"responseLogprobs":false,"response_logprobs":false,"logprobs":1,"audioTimestamp":false,"audio_timestamp":false,"responseMimeType":"application/json","response_mime_type":"application/json","responseModalities":["TEXT"],"response_modalities":["TEXT"],"thinkingConfig":{"thinkingBudget":1},"thinking_config":{"thinking_budget":1},"speechConfig":{},"speech_config":{},"mediaResolution":"MEDIA_RESOLUTION_LOW","media_resolution":"MEDIA_RESOLUTION_LOW"}`},
	}
	for name, s := range chatToolCalls {
		body := `{"id":"c","type":"` + name + `","` + name + `":{"name":"f",`
		if name == "function" {
			body += `"arguments":"{}"}}`
		} else {
			body += `"input":"@@"}}`
		}
		cases = append(cases, struct {
			name string
			s    shape
			body string
		}{"chat call " + name, s, body})
	}
	sources := map[string]string{
		"text":    `{"type":"text","media_type":"text/plain","data":"@@"}`,
		"content": `{"type":"content","content":"@@"}`,
		"base64":  `{"type":"base64","media_type":"application/pdf","data":"AAAA"}`,
		"url":     `{"type":"url","url":"https://example.test/file"}`,
		"file":    `{"type":"file","file_id":"file1"}`,
	}
	for name, s := range documentSources {
		body, ok := sources[name]
		if !ok {
			t.Errorf("document source %q lacks a fixture", name)
			continue
		}
		cases = append(cases, struct {
			name string
			s    shape
			body string
		}{"document " + name, s, body})
	}
	for _, tc := range cases {
		doc, err := PrepareRequestDocument([]byte(tc.body))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		for key := range tc.s {
			if _, ok := doc.object.fields[key]; !ok {
				t.Errorf("%s: member %s lacks a fixture", tc.name, key)
			}
		}
		r := redaction{format: domain.WireFormatOpenAIChat, visit: func(Field) ([]domain.BodyEdit, error) { return nil, nil }}
		r.object(tc.s, doc.object, "")
		if r.err != nil {
			t.Errorf("%s: %v", tc.name, r.err)
		}
	}
}

// Shared syntax fixtures complement the full request fixtures. No new member
// can silently escape the coverage check: it needs either a request value or
// an explicit syntax value here.
var shapeSyntaxFixtures = map[string]string{
	"citations": `[]`, "type": `"text"`, "cache_control": `{"type":"ephemeral"}`, "signature": `"signed"`,
	"id": `"id1"`, "call_id": `"call1"`, "status": `"completed"`, "server_label": `"server"`, "name": `"tool"`,
	"container_id": `"container1"`, "approval_request_id": `"approval1"`, "encrypted_content": `"opaque"`,
	"file_id": `"file1"`, "detail": `"auto"`, "file_data": `"AAAA"`, "file_url": `"https://example.test/file"`, "filename": `"file.txt"`,
	"data": `"AAAA"`, "format": `"wav"`, "is_error": `false`, "url": `"https://example.test/file"`,
}

func checkRegisteredShapeMembers(t *testing.T, format domain.WireFormat, s shape, body string, item bool) {
	t.Helper()
	doc, err := PrepareRequestDocument([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	key := "messages"
	if format == domain.WireFormatOpenAIResponses {
		key = "input"
	}
	entries, _ := jsonArrayItems(doc.object.field(key))
	o := object(entries[0])
	if !item {
		parts, _ := jsonArrayItems(o.field("content"))
		o = object(parts[0])
	}
	checkShapeMemberValues(t, format, s, o, body)
}
func checkShapeMemberValues(t *testing.T, format domain.WireFormat, s shape, o *jsonObject, body string) {
	t.Helper()
	var err error

	for key, h := range s {
		value, ok := o.fields[key]
		if !ok {
			raw, listed := shapeSyntaxFixtures[key]
			if !listed {
				t.Errorf("%s member %s has no fixture in %s", format, key, body)
				continue
			}
			value, err = parseJSONSpans([]byte(raw))
			if err != nil {
				t.Fatal(err)
			}
		}
		r := redaction{format: format, visit: func(Field) ([]domain.BodyEdit, error) { return nil, nil }}
		h(&r, map[string]any{key: value}, "")
		if r.err != nil {
			t.Errorf("%s member %s: %v", format, key, r.err)
		}
	}
}

// The added model validator must not allocate when reading a wire slice.
func TestShapesTokenValidationAllocations(t *testing.T) {
	raw := []byte("models/gemini-2.5-pro")
	allocations := testing.AllocsPerRun(100, func() {
		if !identifierText(string(raw)) {
			t.Fatal("valid model refused")
		}
	})
	if allocations != 0 {
		t.Fatalf("model token validator allocates: %g", allocations)
	}
}

func TestReviewKeyAndValuePathsAreDistinct(t *testing.T) {
	doc, err := PrepareRequestDocument([]byte(`{"messages":[{"content":"value","extra":{"~key":"literal"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	_, err = doc.RedactFields(domain.WireFormatOpenAIChat, func(f Field) ([]domain.BodyEdit, error) {
		if _, ok := seen[f.Path]; ok {
			t.Errorf("ambiguous path %s", f.Path)
		}
		seen[f.Path] = f.Text
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{"/messages/0/content": "value", "/messages/0/content/~key": "content", "/messages/0/extra/~0key": "literal", "/messages/0/extra/~0key/~key": "~key"} {
		if seen[path] != want {
			t.Errorf("%s = %q, want %q", path, seen[path], want)
		}
	}
}

func TestReviewSyntaxFindingsRefuse(t *testing.T) {
	for _, tc := range []struct{ body, target string }{
		{`{"model":"secret"}`, "secret"},
		{`{"tool_choice":{"secret":"auto"}}`, "secret"},
		{`{"messages":[{"content":"safe"}]}`, "content"},
		{`{"messages":[{"tool_call_id":"secret"}]}`, "secret"},
	} {
		doc, err := PrepareRequestDocument([]byte(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		out, err := doc.RedactFields(domain.WireFormatOpenAIChat, func(f Field) ([]domain.BodyEdit, error) {
			if f.Text == tc.target {
				return []domain.BodyEdit{{Start: 0, End: len(f.Text), Replacement: "MASK"}}, nil
			}
			return nil, nil
		})
		if err == nil || len(out.Edits) != 0 {
			t.Errorf("syntax finding forwarded: %s (%v)", tc.body, err)
		}
	}
}

func TestEncodedOpaquePayload(t *testing.T) {
	for _, tc := range []struct {
		s     string
		valid bool
	}{
		{"YWJjZA==", true}, {"YWJjZA", true}, {"-_8=", true}, {"+/8=", true},
		{"a", false}, {"YW Jj", false}, {"YWJj\n", false}, {"====", false},
		{"abc==", false}, {"ab=c", false}, {"+_8=", false},
	} {
		if got := encodedPayload(tc.s); got != tc.valid {
			t.Errorf("%q: %v", tc.s, got)
		}
	}
	for _, tc := range []struct {
		s     string
		valid bool
	}{
		{"data:image/png;base64,YWJjZA==", true},
		{"data:image/svg+xml;base64,YWJjZA==", true},
		{"data:application/vnd.api+json;base64,QQ==", true},
		{"data:image/png;charset=utf-8;base64,QQ==", true},
		{"data:text/plain;CHARSET=US-ASCII;BASE64,QQ==", true},
		{"data:;base64,QQ==", true},
		{"data:;base64,", true},
		{"data:text/plain,secret", false},
		{"data:image/png;base64,a b", false},
		{"data:AKIAIOSFODNN7EXAMPLE;base64,", false},
		{"data:image/png;secret=AKIAIOSFODNN7EXAMPLE;base64,QQ==", false},
		{"data:image/png;charset=utf-8;secret=AKIAIOSFODNN7EXAMPLE;base64,QQ==", false},
		{"data:image/png; charset=utf-8;base64,QQ==", false},
		{"data:image/png;charset=;base64,QQ==", false},
		{"data:image/;base64,QQ==", false},
		{"data:/png;base64,QQ==", false},
		{"data:;charset=utf-8;base64,QQ==", false},
		{"data:image/png;foo=bar;base64,QQ==", false},
		{"data:image/png;charset=" + strings.Repeat("a", 65) + ";base64,QQ==", false},
	} {
		if got := encodedDataURL(tc.s); got != tc.valid {
			t.Errorf("encodedDataURL(%q): %v, want %v", tc.s, got, tc.valid)
		}
	}
}

func TestMimeTypeTextAndPredictionValidation(t *testing.T) {
	for _, tc := range []struct {
		s     string
		valid bool
	}{
		{"image/png", true},
		{"image/svg+xml", true},
		{"application/ld+json", true},
		{"application/vnd.api+json", true},
		{"text/x.enum", true},
		{"text/plain; charset=utf-8", true},
		{"text/plain;charset=utf-8", true},
		{"text/plain; CHARSET=ISO-8859-1", true},
		{"", false},
		{"image", false},
		{"image/", false},
		{"/png", false},
		{"image/png/extra", false},
		{"image/png; foo=bar", false},
		{"image/png; charset=", false},
		{"image/png; charset=utf 8", false},
		{"image/svg+xml; charset=utf-8; extra=1", false},
		{"+/+", false},
		{"AKIAIOSFODNN7EXAMPLE", false},
	} {
		if got := mimeTypeText(tc.s); got != tc.valid {
			t.Errorf("mimeTypeText(%q): %v, want %v", tc.s, got, tc.valid)
		}
	}
	if identifierText("image/svg+xml") {
		t.Error("identifierText must remain strict and reject '+'")
	}

	// predictionOf must reject objects with 2 keys where "content" is absent.
	for _, bad := range []string{
		`{"messages":[],"prediction":{"type":"content","evil":"AKIAIOSFODNN7EXAMPLE"}}`,
		`{"messages":[],"prediction":{"type":"content","extra":"secret"}}`,
		`{"messages":[],"prediction":{"type":"other","content":"ok"}}`,
		`{"messages":[],"prediction":{"type":"content"}}`,
	} {
		doc, err := PrepareRequestDocument([]byte(bad))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := doc.RedactFields(domain.WireFormatOpenAIChat, func(Field) ([]domain.BodyEdit, error) { return nil, nil }); err == nil {
			t.Errorf("accepted invalid prediction: %s", bad)
		}
	}
	for _, good := range []string{
		`{"messages":[],"prediction":{"type":"content","content":"hello"}}`,
		`{"messages":[],"prediction":{"type":"content","content":null}}`,
		`{"messages":[],"prediction":null}`,
	} {
		doc, err := PrepareRequestDocument([]byte(good))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := doc.RedactFields(domain.WireFormatOpenAIChat, func(Field) ([]domain.BodyEdit, error) { return nil, nil }); err != nil {
			t.Errorf("rejected valid prediction %s: %v", good, err)
		}
	}
}
