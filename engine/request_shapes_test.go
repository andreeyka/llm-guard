package engine_test

import (
	"github.com/andreeyka/llm-guard/engine"
	"strings"
	"testing"
)

func TestShapesNestedProviderCredentialsBlock(t *testing.T) {
	for _, key := range []string{"generateContentRequest", "generate_content_request", "request"} {
		w := newWorld(t, withSpec(func(s *engine.PolicySpec) { s.ProviderCredentials = engine.ProviderCredentialsBlock }))
		x := w.begin(engine.Gemini, false)
		body := `{"` + key + `":{"contents":[],"tools":[{"retrieval":{"externalApi":{"apiAuth":{"apiKeyConfig":{"apiKeyString":"nested-secret"}}}}}]}}`
		r := x.Mask(bg, doc(engine.Gemini, body))
		if r.Action != engine.Reject || r.Fault == nil || r.Fault.Code != engine.CodeProviderCredential || r.Body != nil {
			t.Fatalf("nested credential accepted: %+v", r)
		}
	}
}

func TestShapesCoverageHasNoSkippedFields(t *testing.T) {
	for _, tc := range []struct {
		format engine.Format
		body   string
	}{
		{engine.OpenAIChat, `{"messages":[{"name":"ada@lab.test","content":"hi"}]}`},
		{engine.Claude, `{"messages":[{"content":[{"type":"text","text":"hi","citations":[{"cited_text":"ada@lab.test"}]}]}]}`},
		{engine.OpenAIResponses, `{"input":[{"type":"file_search_call","results":[{"name":"ada@lab.test"}]}]}`},
		{engine.Gemini, `{"generationConfig":{"extra":"ada@lab.test"},"contents":[]}`},
	} {
		w := newWorld(t)
		x := w.begin(tc.format, false)
		r := w.mask(x, tc.format, tc.body)
		if !r.Coverage.Complete || r.Coverage.FieldsSkipped != 0 || r.Coverage.FieldsProtected == 0 || strings.Contains(string(r.Body), "ada@lab.test") {
			t.Fatalf("%s: incomplete protection: %+v %s", tc.format, r.Coverage, r.Body)
		}
	}
}
