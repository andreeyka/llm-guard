package engine_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine"
)

func TestAuditReviewEncodedDataURLHeaderValidation(t *testing.T) {
	badURLs := []string{
		"data:AKIAIOSFODNN7EXAMPLE;base64,",
		"data:image/png;secret=AKIAIOSFODNN7EXAMPLE;base64,QQ==",
		"data:image/png;charset=utf-8;secret=AKIAIOSFODNN7EXAMPLE;base64,QQ==",
		"data:image/png; charset=utf-8;base64,QQ==",
		"data:image/AKIAIOSFODNN7EXAMPLE;base64,QQ==",
		"data:image/png;charset=AKIAIOSFODNN7EXAMPLE;base64,QQ==",
		"data:;charset=utf-8;base64,QQ==",
	}
	goodURLs := []string{
		"data:image/png;base64,QQ==",
		"data:image/svg+xml;base64,QQ==",
		"data:application/vnd.api+json;base64,QQ==",
		"data:image/png;charset=utf-8;base64,QQ==",
		"data:;base64,QQ==",
	}

	for _, cache := range []bool{false, true} {
		w := newWorld(t)
		if cache {
			w = newWorld(t, withCache())
		}
		for _, u := range badURLs {
			for _, tc := range []struct {
				format engine.Format
				body   string
			}{
				{engine.OpenAIChat, fmt.Sprintf(`{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":%q}}]}]}`, u)},
				{engine.OpenAIChat, fmt.Sprintf(`{"messages":[{"role":"user","content":[{"type":"file","file":{"file_data":%q}}]}]}`, u)},
				{engine.OpenAIResponses, fmt.Sprintf(`{"input":[{"role":"user","content":[{"type":"input_file","file_data":%q}]}]}`, u)},
			} {
				r := w.begin(tc.format, false).Mask(bg, doc(tc.format, tc.body))
				if r.Action != engine.Reject {
					t.Errorf("cache=%v bad data URL accepted (%s): %s", cache, tc.format, u)
				}
			}
		}
		for _, u := range goodURLs {
			for _, tc := range []struct {
				format engine.Format
				body   string
			}{
				{engine.OpenAIChat, fmt.Sprintf(`{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":%q}}]}]}`, u)},
				{engine.OpenAIChat, fmt.Sprintf(`{"messages":[{"role":"user","content":[{"type":"file","file":{"file_data":%q}}]}]}`, u)},
				{engine.OpenAIResponses, fmt.Sprintf(`{"input":[{"role":"user","content":[{"type":"input_file","file_data":%q}]}]}`, u)},
			} {
				r := w.begin(tc.format, false).Mask(bg, doc(tc.format, tc.body))
				if r.Action == engine.Reject {
					t.Errorf("cache=%v valid data URL rejected (%s): %s (%v)", cache, tc.format, u, r.Fault)
				}
			}
		}
	}
}

func TestAuditReviewPredictionMissingContent(t *testing.T) {
	w := newWorld(t)
	bad := `{"messages":[{"role":"user","content":"hi"}],"prediction":{"type":"content","evil":"AKIAIOSFODNN7EXAMPLE"}}`
	if r := w.begin(engine.OpenAIChat, false).Mask(bg, doc(engine.OpenAIChat, bad)); r.Action != engine.Reject {
		t.Fatalf("prediction without content accepted: action=%v body=%s", r.Action, r.Body)
	}
	good := `{"messages":[{"role":"user","content":"hi"}],"prediction":{"type":"content","content":"contact ` + email + `"}}`
	r := w.begin(engine.OpenAIChat, false).Mask(bg, doc(engine.OpenAIChat, good))
	if r.Action != engine.ForwardProtected || strings.Contains(string(r.Body), email) {
		t.Fatalf("valid prediction not masked: action=%v fault=%v body=%s", r.Action, r.Fault, r.Body)
	}
}

func TestAuditReviewEvaluateRespectsImmutable(t *testing.T) {
	// A compound secret rule that hides two components of the URL query, so
	// its sample widens over the email it also covers.
	w := newWorld(t, withSpec(func(s *engine.PolicySpec) {
		s.Layers = []engine.Layer{{Name: "compound.yaml", YAML: []byte(`version: 4
rules:
  - id: test_query_credentials
    category: SECRETS
    action: enforce
    tier: structured
    scope: {immutable: true}
    pattern: 'user=(?P<user>[^&\s]+)&token=(?P<token>[A-Za-z0-9]{20,})'
    layout:
      value: $match
      parts:
        - literal: user=
        - hide: {capture: user, type: secret}
        - literal: '&token='
        - hide: {capture: token, type: secret}
`)}}
	}))
	// Immutable field carrying a non-immutable PII value (email) must not produce findings
	// in EvaluateReplay, matching live Mask behavior.
	body := `{"contents":[{"parts":[{"text":"hello"}]}],"generationConfig":{"speechConfig":{"multiSpeakerVoiceConfig":{"speakerVoiceConfigs":[{"speaker":"` + email + `","voiceConfig":{"prebuiltVoiceConfig":{"voiceName":"Kore"}}}]}}}}`
	if r := w.begin(engine.Gemini, false).Mask(bg, doc(engine.Gemini, body)); r.Action != engine.ForwardProtected || r.Changed {
		t.Fatalf("live mask expected unchanged ForwardProtected, got action=%v changed=%v fault=%v", r.Action, r.Changed, r.Fault)
	}
	res := evaluate(t, w, nil, engine.EvaluationRequest{
		Kind:    engine.EvaluateReplay,
		Capture: originals,
		Replay: &engine.ReplayRequest{
			Against:        w.pol,
			Document:       doc(engine.Gemini, body),
			EndpointID:     "gemini",
			IncludeObserve: true,
		},
	})
	for _, f := range res.Replay.Current {
		if len(f.Findings) > 0 {
			t.Fatalf("EvaluateReplay reported findings on immutable non-secret field %s: %+v", f.Field.Path, f.Findings)
		}
	}

	// Immutable field carrying a compound secret rule (which is immutable-aware) IS still flagged
	// in EvaluateReplay, while the non-immutable email in the same URL is NOT flagged.
	const tokenSecret = "Q8zX4mN2pL7vR1tK9wB3cY6hJ5"
	secretURL := "https://example.com/a.png?user=" + email + "&token=" + tokenSecret
	secretBody := fmt.Sprintf(`{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":%q}}]}]}`, secretURL)
	res = evaluate(t, w, nil, engine.EvaluationRequest{
		Kind:    engine.EvaluateReplay,
		Capture: originals,
		Replay: &engine.ReplayRequest{
			Against:        w.pol,
			Document:       doc(engine.OpenAIChat, secretBody),
			EndpointID:     "openai-chat",
			IncludeObserve: true,
		},
	})
	var secretFinding *engine.Finding
	for i := range res.Replay.Current {
		f := &res.Replay.Current[i]
		if f.Field.Path == "/messages/0/content/0/image_url/url" {
			for j := range f.Findings {
				g := &f.Findings[j]
				if g.RuleID == "email" {
					t.Fatalf("EvaluateReplay matched non-immutable email rule on immutable URL field: %+v", g)
				}
				if strings.Contains(secretURL[g.Decoded.Start:g.Decoded.End], tokenSecret) {
					secretFinding = g
				}
			}
		}
	}
	if secretFinding == nil {
		t.Fatal("EvaluateReplay missed compound secret on immutable URL field")
	}

	// HitExample on the immutable URL field must also pass Immutable: true to DetectField,
	// so the non-immutable email in the same URL is not treated as a foreign finding blocking
	// compound snippet widening.
	hit := engine.HitExampleRequest{
		Document:     doc(engine.OpenAIChat, secretBody),
		EndpointID:   "openai-chat",
		Path:         "/messages/0/content/0/image_url/url",
		RuleID:       secretFinding.RuleID,
		Hit:          *secretFinding.Decoded,
		ContextBytes: 4096,
	}
	hitRes := evaluate(t, w, nil, engine.EvaluationRequest{
		Kind:     engine.EvaluateExamples,
		Capture:  originals,
		Examples: &engine.ExamplesRequest{Hit: &hit},
	})
	if hitRes.HitExample == nil || !hitRes.HitExample.Available || !strings.Contains(hitRes.HitExample.Text, tokenSecret) || !strings.Contains(hitRes.HitExample.Text, email) {
		t.Fatalf("HitExample on immutable field did not respect Immutable: %+v", hitRes.HitExample)
	}
}

func TestAuditReviewRFC6838MediaTypes(t *testing.T) {
	w := newWorld(t)
	validCases := []struct {
		name   string
		format engine.Format
		body   string
	}{
		{"gemini-inline-svg", engine.Gemini, `{"contents":[{"parts":[{"inlineData":{"mimeType":"image/svg+xml","data":"QQ=="}}]}]}`},
		{"gemini-inline-snake-ldjson", engine.Gemini, `{"contents":[{"parts":[{"inline_data":{"mime_type":"application/ld+json","data":"QQ=="}}]}]}`},
		{"gemini-file-vnd", engine.Gemini, `{"contents":[{"parts":[{"fileData":{"mimeType":"application/vnd.api+json","fileUri":"gs://b/doc"}}]}]}`},
		{"gemini-file-snake-charset", engine.Gemini, `{"contents":[{"parts":[{"file_data":{"mime_type":"text/plain; charset=utf-8","file_uri":"gs://b/doc"}}]}]}`},
		{"gemini-response-mime", engine.Gemini, `{"contents":[{"parts":[{"text":"hi"}]}],"generationConfig":{"responseMimeType":"application/ld+json"}}`},
		{"gemini-response-mime-snake", engine.Gemini, `{"contents":[{"parts":[{"text":"hi"}]}],"generation_config":{"response_mime_type":"application/vnd.api+json"}}`},
		{"claude-doc-base64-svg", engine.Claude, `{"model":"m","max_tokens":5,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/svg+xml","data":"QQ=="}}]}]}`},
		{"claude-doc-text-charset", engine.Claude, `{"model":"m","max_tokens":5,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"text","media_type":"text/plain; charset=utf-8","data":"hello"}}]}]}`},
		{"schema-content-media-type", engine.OpenAIChat, `{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object","properties":{"payload":{"type":"string","contentMediaType":"application/ld+json"}}}}}]}`},
	}
	for _, tc := range validCases {
		r := w.begin(tc.format, false).Mask(bg, doc(tc.format, tc.body))
		if r.Action == engine.Reject {
			t.Errorf("%s rejected valid RFC 6838 MIME type: %v", tc.name, r.Fault)
		}
	}

	invalidCases := []struct {
		name   string
		format engine.Format
		body   string
	}{
		{"gemini-bad-mime", engine.Gemini, `{"contents":[{"parts":[{"inlineData":{"mimeType":"not-a-mime","data":"QQ=="}}]}]}`},
		{"gemini-secret-mime", engine.Gemini, `{"contents":[{"parts":[{"inlineData":{"mimeType":"image/AKIAIOSFODNN7EXAMPLE","data":"QQ=="}}]}]}`},
		{"gemini-extra-param", engine.Gemini, `{"contents":[{"parts":[{"inlineData":{"mimeType":"text/plain; secret=AKIAIOSFODNN7EXAMPLE","data":"QQ=="}}]}]}`},
		{"claude-bad-media-type", engine.Claude, `{"model":"m","max_tokens":5,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/svg+xml; foo=bar","data":"QQ=="}}]}]}`},
		{"schema-bad-content-media-type", engine.OpenAIChat, `{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object","properties":{"payload":{"type":"string","contentMediaType":"not-a-mime"}}}}}]}`},
	}
	for _, tc := range invalidCases {
		r := w.begin(tc.format, false).Mask(bg, doc(tc.format, tc.body))
		if r.Action != engine.Reject {
			t.Errorf("%s accepted invalid MIME type: action=%v", tc.name, r.Action)
		}
	}
}
