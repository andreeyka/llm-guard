package engine_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine"
)

func TestEN3ReviewSchemaKinds(t *testing.T) {
	for _, schema := range []string{
		`{"properties":{"x":{"format":"contact ada@lab.test"}}}`,
		`{"type":"string, ask ada@lab.test"}`,
		`{"minimum":"ask ada@lab.test"}`,
		`{"properties":{"x":{"items":"Ask ada@lab.test"}}}`,
		`{"not":"Ask ada@lab.test"}`,
		`{"minLength":{"value":"ada@lab.test"}}`,
		`{"uniqueItems":"ada@lab.test"}`,
	} {
		for _, cache := range []bool{false, true} {
			w := newWorld(t)
			if cache {
				w = newWorld(t, withCache())
			}
			body := `{"tools":[{"name":"f","input_schema":` + schema + `}]}`
			r := w.begin(engine.Claude, false).Mask(bg, doc(engine.Claude, body))
			if r.Action != engine.Reject || r.Body != nil {
				t.Errorf("cache=%v accepted malformed schema %s: %s", cache, schema, r.Body)
			}
		}
	}
}

func TestEN3ReviewNamespace(t *testing.T) {
	for _, cache := range []bool{false, true} {
		w := newWorld(t)
		if cache {
			w = newWorld(t, withCache())
		}
		body := `{"tools":[{"type":"namespace","name":"crm","description":"Contact ada@lab.test","tools":[{"type":"function","name":"lookup_user","parameters":{"$id":"https://schemas.acme.internal/user.json","type":"object","properties":{"email":{"type":"string","format":"email"}}}}]}]}`
		for i := 0; i < 2; i++ {
			r := w.begin(engine.OpenAIResponses, false).Mask(bg, doc(engine.OpenAIResponses, body))
			if r.Action != engine.ForwardProtected || strings.Contains(string(r.Body), "ada@lab.test") || !strings.Contains(string(r.Body), `"$id":"https://schemas.acme.internal/user.json"`) {
				t.Fatalf("namespace changed syntax or leaked text: %s %v", r.Body, r.Fault)
			}
		}
	}
}

func TestEN3ReviewRetrievalEndpoint(t *testing.T) {
	for _, external := range []string{"externalApi", "external_api"} {
		for _, secret := range []bool{false, true} {
			w := newWorld(t, withCache())
			url := "https://schemas.acme.internal/search"
			if secret {
				url += "?token=" + probeKey
			}
			body := fmt.Sprintf(`{"contents":[],"tools":[{"retrieval":{%q:{"endpoint":%q,"description":"ada@lab.test"}}}]}`, external, url)
			r := w.begin(engine.Gemini, false).Mask(bg, doc(engine.Gemini, body))
			if secret {
				if r.Action != engine.Reject {
					t.Fatalf("secret endpoint forwarded: %s", r.Body)
				}
			} else if r.Action != engine.ForwardProtected || !strings.Contains(string(r.Body), url) || strings.Contains(string(r.Body), "ada@lab.test") {
				t.Fatalf("endpoint changed or description leaked: %s %v", r.Body, r.Fault)
			}
		}
	}
}

func TestEN3SDKToolsAndSchemas(t *testing.T) {
	for _, tc := range []struct {
		name   string
		format engine.Format
		body   string
	}{
		{"chat", engine.OpenAIChat, `{"model":"gpt-4o","messages":[{"role":"user","content":"Find the weather"}],"tools":[{"type":"function","function":{"name":"get_weather","description":"Fetch weather","strict":true,"parameters":{"type":"object","properties":{"city":{"type":"string","description":"City name","default":"ada@lab.test"}},"required":["city"],"additionalProperties":false}}}],"tool_choice":"auto","response_format":{"type":"json_schema","json_schema":{"name":"weather","strict":true,"schema":{"type":"object","properties":{"forecast":{"type":"string"}},"required":["forecast"],"additionalProperties":false}}}}`},
		{"responses", engine.OpenAIResponses, `{"model":"gpt-5","input":"Find documentation","tools":[{"type":"web_search_preview","search_context_size":"medium","user_location":{"type":"approximate","country":"US","city":"Boston","timezone":"America/New_York"}},{"type":"mcp","server_label":"docs","server_url":"https://example.com/mcp","require_approval":"never","allowed_tools":["search"]},{"type":"function","name":"search","description":"Search documents","strict":false,"parameters":{"type":"object","properties":{"query":{"type":"string","examples":["ada@lab.test"]}},"required":["query"]}}],"text":{"verbosity":"medium","format":{"type":"json_schema","name":"answer","strict":true,"schema":{"type":"object","properties":{"answer":{"type":"string"}},"required":["answer"],"additionalProperties":false}}}}`},
		{"claude", engine.Claude, `{"model":"claude-sonnet-4-5","max_tokens":1024,"messages":[{"role":"user","content":"Search documents"}],"tools":[{"name":"search","description":"Search documents","input_schema":{"type":"object","properties":{"query":{"type":"string","default":"ada@lab.test"}},"required":["query"]},"cache_control":{"type":"ephemeral"}},{"type":"web_search_20250305","name":"web_search","max_uses":5,"allowed_domains":["example.com"]}],"output_config":{"format":{"type":"json_schema","schema":{"type":"object","properties":{"result":{"type":"string"}},"required":["result"],"additionalProperties":false}}}}`},
		{"gemini", engine.Gemini, `{"contents":[{"role":"user","parts":[{"text":"Find the weather"}]}],"tools":[{"functionDeclarations":[{"name":"get_weather","description":"Fetch weather","parameters":{"type":"OBJECT","properties":{"city":{"type":"STRING","enum":["Boston","ada@lab.test"]}},"required":["city"]},"responseJsonSchema":{"type":"object","properties":{"temperature":{"type":"number"}}}}]}],"toolConfig":{"functionCallingConfig":{"mode":"AUTO"}},"generationConfig":{"temperature":0.5,"responseMimeType":"application/json","responseSchema":{"type":"OBJECT","properties":{"forecast":{"type":"STRING"}},"propertyOrdering":["forecast"],"required":["forecast"]}}}`},
		{"responses-text", engine.OpenAIResponses, `{"model":"gpt-5","input":"Hi","text":{"format":{"type":"text","extra":"ada@lab.test"}}}`},
	} {
		for _, cache := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{false: "/plain", true: "/cache"}[cache], func(t *testing.T) {
				w := newWorld(t)
				if cache {
					w = newWorld(t, withCache())
				}
				for i := 0; i < 2; i++ {
					r := w.begin(tc.format, false).Mask(bg, doc(tc.format, tc.body))
					if r.Action != engine.ForwardProtected || strings.Contains(string(r.Body), "ada@lab.test") || !r.Coverage.Complete || r.Coverage.FieldsSkipped != 0 {
						t.Fatalf("action=%v fault=%v coverage=%+v body=%s", r.Action, r.Fault, r.Coverage, r.Body)
					}
				}
			})
		}
	}
}

func TestEN3ImmutableToolSecrets(t *testing.T) {
	for _, body := range []string{
		`{"tools":[{"type":"function","name":"` + probeKey + `","parameters":{}}]}`,
		`{"tools":[{"type":"mcp","server_label":"docs","server_url":"https://example.com/?token=` + probeKey + `"}]}`,
		`{"tools":[{"type":"function","name":"f","parameters":{"properties":{"` + probeKey + `":{"type":"string"}}}}]}`,
		`{"text":{"format":{"type":"json_schema","name":"f","schema":{"$ref":"https://example.com/?token=` + probeKey + `"}}}}`,
	} {
		for _, cache := range []bool{false, true} {
			w := newWorld(t)
			if cache {
				w = newWorld(t, withCache())
			}
			r := w.begin(engine.OpenAIResponses, false).Mask(bg, doc(engine.OpenAIResponses, body))
			if r.Action != engine.Reject || r.Body != nil {
				t.Fatalf("secret syntax forwarded: %s", r.Body)
			}
		}
	}
}

func TestEN3SchemaImmutableScope(t *testing.T) {
	for _, immutable := range []bool{false, true} {
		src := inventoryRule
		if immutable {
			src = strings.Replace(src, "category: PII", "category: PII\n    scope: {immutable: true}", 1)
		}
		w := newWorld(t, withCache(), withSpec(func(s *engine.PolicySpec) {
			s.Builtins = mapFS(map[string]string{"inventory.yaml": src})
		}))
		body := `{"tools":[{"name":"f","input_schema":{"type":"object","properties":{"INV-42":{"type":"string","enum":["INV-42"]}},"required":["INV-42"]}}]}`
		for i := 0; i < 2; i++ {
			r := w.begin(engine.Claude, false).Mask(bg, doc(engine.Claude, body))
			if immutable {
				if r.Action != engine.Reject || r.Body != nil {
					t.Fatalf("immutable finding forwarded: %s", r.Body)
				}
			} else if r.Action != engine.ForwardProtected || strings.Count(string(r.Body), "INV-42") != 2 || !strings.Contains(string(r.Body), `"properties":{"INV-42":`) {
				t.Fatalf("schema syntax/text scope mismatch: %s, %v", r.Body, r.Fault)
			}
		}
	}
}
