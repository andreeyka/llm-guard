package protocol

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

func TestAGYV1InternalRequestAndProviderCredentials(t *testing.T) {
	const cred = "sk-proj-Zx9QmW4tLr8vKp2NcY7bHd5sGf3jTq6aEu1oIx0z"
	body := `{"project":"projects/agy-1","model":"gemini-3-pro","userAgent":"antigravity/1.15.8 (linux; amd64)","requestType":"agent","requestId":"agent/req-1","extraMeta":"@@",` +
		`"request":{"sessionId":"sess-1","systemInstruction":{"parts":[{"text":"sys @@"}]},"contents":[` +
		`{"role":"user","parts":[{"text":"user @@"},{"inlineData":{"mimeType":"image/png","data":"YWJjZA=="}}]},` +
		`{"role":"model","parts":[{"text":"think","thought":true,"thoughtSignature":"c2ln"},{"functionCall":{"name":"default_api:exec","args":{"cmd":"echo @@"}}}]},` +
		`{"role":"function","parts":[{"functionResponse":{"name":"default_api:exec","response":{"out":"@@"}}}]}],` +
		`"tools":[{"functionDeclarations":[{"name":"default_api:exec","description":"run @@"}]},{"retrieval":{"externalApi":{"endpoint":"https://ext.test","apiAuth":{"apiKeyConfig":{"apiKeyString":"` + cred + `"}}}}}]}}`

	raw := strings.ReplaceAll(body, "@@", secret)
	out, edits, err := walkMasked(t, domain.WireFormatGemini, raw)
	if err != nil {
		t.Fatalf("walkMasked(v1internal): %v", err)
	}
	if edits != 6 || strings.Contains(out, secret) {
		t.Fatalf("edits=%d (want 6), out=%s", edits, out)
	}
	if !strings.Contains(out, `"apiKeyString":"`+cred+`"`) {
		t.Fatalf("provider credential inside request.tools was modified: %s", out)
	}
	spans, ok := ProviderCredentials(domain.WireFormatGemini, []byte(raw))
	if !ok || len(spans) != 1 || string([]byte(raw)[spans[0].Start:spans[0].End]) != `"`+cred+`"` {
		t.Fatalf("ProviderCredentials(v1internal): ok=%v spans=%+v", ok, spans)
	}
	redacted, count, ok := RedactProviderCredentials(domain.WireFormatGemini, []byte(raw))
	if !ok || count != 1 || bytes.Contains(redacted, []byte(cred)) {
		t.Fatalf("RedactProviderCredentials(v1internal): ok=%v count=%d", ok, count)
	}
}

func TestAGYV1InternalMaskedStreamSupport(t *testing.T) {
	cases := []struct {
		name     string
		body     string
		wantSupp bool
		wantExt  bool
	}{
		{
			name:     "wrapped_text_and_thinking",
			body:     `{"project":"p","model":"m","request":{"generationConfig":{"thinkingConfig":{"includeThoughts":true,"thinkingBudget":1024},"temperature":0.2},"contents":[{"role":"user","parts":[{"text":"hi"}]}]}}`,
			wantSupp: true,
			wantExt:  false,
		},
		{
			name:     "wrapped_tools_and_inline_image",
			body:     `{"project":"p","model":"m","request":{"contents":[{"role":"user","parts":[{"text":"hi"},{"inlineData":{"mimeType":"image/png","data":"YWJj"}}]}],"tools":[{"functionDeclarations":[{"name":"default_api:read_file"}]}]}}`,
			wantSupp: true,
			wantExt:  true,
		},
		{
			name:     "wrapped_empty_tools",
			body:     `{"project":"p","request":{"contents":[{"role":"user","parts":[{"text":"hi"}]}],"tools":[]}}`,
			wantSupp: true,
			wantExt:  false,
		},
		{
			name:     "non_object_request",
			body:     `{"request":"bad"}`,
			wantSupp: false,
			wantExt:  false,
		},
		{
			name:     "double_nested_request",
			body:     `{"request":{"request":{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}}}`,
			wantSupp: false,
			wantExt:  false,
		},
		{
			name:     "conflicting_outer_contents",
			body:     `{"contents":[{"parts":[{"text":"outer"}]}],"request":{"contents":[{"parts":[{"text":"inner"}]}]}}`,
			wantSupp: false,
			wantExt:  false,
		},
		{
			name:     "conflicting_outer_tools",
			body:     `{"tools":[{"functionDeclarations":[{"name":"f"}]}],"request":{"contents":[{"parts":[{"text":"inner"}]}]}}`,
			wantSupp: false,
			wantExt:  false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := PrepareRequestDocument([]byte(tc.body))
			if err != nil {
				t.Fatalf("PrepareRequestDocument: %v", err)
			}
			supp, ext := doc.MaskedStreamSupport(domain.WireFormatGemini)
			if supp != tc.wantSupp || ext != tc.wantExt {
				t.Fatalf("MaskedStreamSupport = (%v, %v), want (%v, %v)", supp, ext, tc.wantSupp, tc.wantExt)
			}
		})
	}
}

func TestAGYV1InternalBufferedResponseRestore(t *testing.T) {
	const marker = "[dlp:domain:XXXXXXXX]"
	// Marker appears in model text, functionCall args, signed thought (must NOT restore),
	// and provider metadata (modelVersion, responseId, traceId — must NOT restore).
	raw := `{"response":{"candidates":[{"index":0,"content":{"role":"model","parts":[` +
		`{"text":"signed ` + marker + `","thought":true,"thoughtSignature":"c2ln"},` +
		`{"text":"answer ` + marker + `"},` +
		`{"functionCall":{"name":"exec","args":{"host":"` + marker + `"}}},` +
		`{"executableCode":{"language":"PYTHON","code":"print('` + marker + `')"}}` +
		`]},"finishReason":"STOP"}],"modelVersion":"` + marker + `","responseId":"` + marker + `","usageMetadata":{"promptTokenCount":1}},"traceId":"` + marker + `"}`

	got, hits, err := DemaskObserved(t.Context(), []byte(raw), domain.WireFormatGemini, syntheticResolver{})
	if err != nil {
		t.Fatalf("DemaskObserved: %v", err)
	}
	if len(hits) != 3 {
		t.Fatalf("len(hits) = %d, want 3: %+v", len(hits), hits)
	}
	out := string(got)
	if !strings.Contains(out, `"text":"answer lab.test"`) ||
		!strings.Contains(out, `"host":"lab.test"`) ||
		!strings.Contains(out, `"code":"print('lab.test')"`) {
		t.Fatalf("model text not restored: %s", out)
	}
	if !strings.Contains(out, `"text":"signed `+marker+`"`) {
		t.Fatalf("signed thought was restored: %s", out)
	}
	if !strings.Contains(out, `"modelVersion":"`+marker+`"`) ||
		!strings.Contains(out, `"responseId":"`+marker+`"`) ||
		!strings.Contains(out, `"traceId":"`+marker+`"`) {
		t.Fatalf("provider metadata was unexpectedly modified: %s", out)
	}
	for _, h := range hits {
		if !strings.HasPrefix(h.Path, "/response/candidates/0/") {
			t.Fatalf("unexpected hit path %q, want /response/candidates/0/...", h.Path)
		}
	}
}

func TestAGYV1InternalSSEStreamRestore(t *testing.T) {
	const marker = "[dlp:domain:XXXXXXXX]"
	f1 := `data: {"response":{"candidates":[{"index":0,"content":{"role":"model","parts":[{"text":"hi ` + marker[:10] + `"}]}}]},"traceId":"t1"}` + "\n\n"
	f2 := `data: {"response":{"candidates":[{"index":0,"content":{"role":"model","parts":[{"text":"` + marker[10:] + `!"},{"functionCall":{"name":"exec","args":{"host":"` + marker + `"}}}]},"finishReason":"STOP"}]},"traceId":"t1"}` + "\n\n"
	f3 := `data: {"response":{"usageMetadata":{"totalTokenCount":42}},"traceId":"t1"}` + "\n\n"

	r := NewWireStream(t.Context(), strings.NewReader(f1+f2+f3), domain.WireFormatGemini, syntheticResolver{}, 65536)
	got, err := io.ReadAll(r)
	if err != nil || r.Incomplete() {
		t.Fatalf("stream err=%v incomplete=%v out=%s", err, r.Incomplete(), got)
	}
	out := string(got)
	if strings.Contains(out, marker) || !strings.Contains(out, `"text":"hi lab.test`) || !strings.Contains(out, `"host":"lab.test"`) {
		t.Fatalf("unexpected stream output: %s", out)
	}
	occ := r.ConfirmedOccurrences()
	if len(occ) != 2 {
		t.Fatalf("len(occ) = %d, want 2: %+v", len(occ), occ)
	}
	for _, h := range occ {
		if !strings.HasPrefix(h.Path, "/response/candidates/0/") {
			t.Fatalf("unexpected stream hit path %q", h.Path)
		}
	}

	// Mid-stream wrapped error frame triggers pass-through / incomplete.
	errFrame := `data: {"response":{"error":{"code":503,"message":"overloaded"}}}` + "\n\n"
	er := NewWireStream(t.Context(), strings.NewReader(errFrame), domain.WireFormatGemini, syntheticResolver{}, 65536)
	eout, err := io.ReadAll(er)
	if err != nil || !er.Incomplete() || string(eout) != errFrame {
		t.Fatalf("wrapped error frame: err=%v incomplete=%v out=%s", err, er.Incomplete(), eout)
	}
}
