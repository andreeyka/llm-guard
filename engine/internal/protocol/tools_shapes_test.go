package protocol

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

func TestResponsesToolsAreRead(t *testing.T) {
	for _, tool := range []string{
		`{"type":"web_search","user_location":{"type":"approximate","city":"@@"}}`,
		`{"type":"mcp","server_label":"docs","server_description":"@@"}`,
		`{"type":"file_search","filters":{"key":"owner","value":"@@"}}`,
		`{"type":"code_interpreter","container":{"extra":"@@"}}`,
		`{"type":"custom","name":"f","format":{"type":"grammar","definition":"@@"}}`,
	} {
		check(t, domain.WireFormatOpenAIResponses, "tool", fixture{body: `{"tools":[` + tool + `]}`})
	}
	body := `{"tools":[{"type":"mcp","server_url":"https://example.com/mcp","authorization":"credential","headers":{"X":"credential"},"server_description":"description"}]}`
	d, _ := PrepareRequestDocument([]byte(body))
	url := false
	_, err := d.RedactFields(domain.WireFormatOpenAIResponses, func(f Field) ([]domain.BodyEdit, error) {
		if f.Text == "credential" {
			t.Error("credential visited")
		}
		if strings.HasSuffix(f.Path, "/server_url") {
			url = f.Immutable
		}
		return nil, nil
	})
	if err != nil || !url {
		t.Fatalf("URL must be immutable: %v, %v", url, err)
	}
}

func TestClaudeServerToolsAreRead(t *testing.T) {
	check(t, domain.WireFormatClaude, "server tool", fixture{body: `{"tools":[{"type":"web_search_20250305","name":"web_search","max_uses":5,"user_location":{"city":"@@"},"allowed_domains":["@@"]}]}`})
}

func TestToolCredentialsOnlyAtRegisteredRequestPositions(t *testing.T) {
	// additional_tools is conversation data, not a providerCredentials path.
	check(t, domain.WireFormatOpenAIResponses, "additional tools credentials", fixture{body: `{"input":[{"type":"additional_tools","tools":[{"type":"mcp","authorization":"@@","headers":{"X":"@@"}}]}]}`})
}

func TestToolShapeRegistryCoverage(t *testing.T) {
	fixtures := map[domain.WireFormat]map[string]string{
		domain.WireFormatOpenAIChat: {
			"function": `{"type":"function","function":{"name":"f","description":"@@","parameters":{"title":"@@"},"strict":true}}`,
			"custom":   `{"type":"custom","custom":{"name":"f","description":"@@","format":{"type":"text","extra":"@@"}}}`,
		},
		domain.WireFormatOpenAIResponses: {
			"namespace": `{"type":"namespace","name":"crm","description":"@@","tools":[{"type":"function","name":"f","parameters":{"$id":"https://schemas.acme.internal/user.json","description":"@@"}}]}`,
			"function":  `{"type":"function","name":"f","description":"@@","parameters":{"title":"@@"},"strict":true}`,
			"custom":    `{"type":"custom","name":"f","description":"@@","format":{"type":"text","extra":"@@"}}`,
			"mcp":       `{"type":"mcp","server_label":"docs","connector_id":"connector_abc","server_url":"https://example.com/mcp","require_approval":{"extra":"@@"},"allowed_tools":["@@"]}`,
		},
		domain.WireFormatClaude: {
			"":       `{"name":"f","description":"@@","input_schema":{"title":"@@"},"cache_control":{"type":"ephemeral"}}`,
			"custom": `{"type":"custom","name":"f","description":"@@","input_schema":{"title":"@@"},"cache_control":{"type":"ephemeral"}}`,
		},
	}
	for _, typ := range []string{"web_search", "web_search_preview", "web_search_preview_2025_03_11", "file_search", "code_interpreter", "image_generation", "computer_use_preview", "local_shell", "shell", "apply_patch"} {
		fixtures[domain.WireFormatOpenAIResponses][typ] = fmt.Sprintf(`{"type":%q,"name":"tool","cache_control":{"type":"ephemeral"},"max_uses":2,"extra":"@@"}`, typ)
	}
	for format, shapes := range toolShapes {
		for typ := range shapes {
			body, ok := fixtures[format][typ]
			if !ok {
				t.Errorf("missing tool fixture: %s/%s", format, typ)
				continue
			}
			check(t, format, typ, fixture{body: `{"tools":[` + body + `]}`})
		}
	}
	for _, prefix := range claudeHostedToolPrefixes {
		check(t, domain.WireFormatClaude, prefix, fixture{body: fmt.Sprintf(`{"tools":[{"type":%q,"name":"tool","max_uses":2,"cache_control":{"type":"ephemeral"},"extra":"@@"}]}`, prefix+"20250101")})
	}
	for _, declarations := range []string{"functionDeclarations", "function_declarations"} {
		for _, key := range []string{"parameters", "parametersJsonSchema", "parameters_json_schema", "response", "responseJsonSchema", "response_json_schema"} {
			check(t, domain.WireFormatGemini, key, fixture{body: fmt.Sprintf(`{"tools":[{%q:[{"name":"f","description":"@@","behavior":"BLOCKING",%q:{"title":"@@"}}]}]}`, declarations, key)})
		}
	}
}

func TestSchemaTextIsRead(t *testing.T) {
	schema := `{"type":"object","properties":{"x":{"type":"string","title":"@@","description":"@@","default":"@@","const":"@@","enum":["@@"],"examples":["@@"],"$comment":"@@","x-extension":"@@"}},"required":["x"],"additionalProperties":false}`
	for _, tc := range []struct {
		format domain.WireFormat
		body   string
	}{
		{domain.WireFormatOpenAIChat, `{"tools":[{"type":"function","function":{"name":"f","parameters":%s}}]}`},
		{domain.WireFormatOpenAIChat, `{"functions":[{"name":"f","parameters":%s}]}`},
		{domain.WireFormatOpenAIChat, `{"response_format":{"type":"json_schema","json_schema":{"name":"f","schema":%s}}}`},
		{domain.WireFormatOpenAIResponses, `{"tools":[{"type":"function","name":"f","parameters":%s}]}`},
		{domain.WireFormatOpenAIResponses, `{"text":{"format":{"type":"json_schema","name":"f","schema":%s}}}`},
		{domain.WireFormatOpenAIResponses, `{"input":[{"type":"mcp_list_tools","tools":[{"name":"f","input_schema":%s}]}]}`},
		{domain.WireFormatOpenAIResponses, `{"input":[{"type":"additional_tools","tools":[{"type":"function","name":"f","parameters":%s}]}]}`},
		{domain.WireFormatClaude, `{"tools":[{"name":"f","input_schema":%s}]}`},
		{domain.WireFormatClaude, `{"output_format":{"type":"json_schema","schema":%s}}`},
		{domain.WireFormatClaude, `{"output_config":{"format":{"type":"json_schema","schema":%s}}}`},
		{domain.WireFormatGemini, `{"tools":[{"functionDeclarations":[{"name":"f","parameters":%s}]}]}`},
		{domain.WireFormatGemini, `{"generationConfig":{"responseSchema":%s}}`},
	} {
		check(t, tc.format, "schema", fixture{body: fmt.Sprintf(tc.body, schema)})
	}
	for _, wrapper := range []string{`{"properties":{"x":%s}}`, `{"patternProperties":{"^x":%s}}`, `{"$defs":{"x":%s}}`, `{"definitions":{"x":%s}}`, `{"dependentSchemas":{"x":%s}}`, `{"items":%s}`, `{"items":[%s]}`, `{"prefixItems":[%s]}`, `{"allOf":[%s]}`, `{"anyOf":[%s]}`, `{"oneOf":[%s]}`, `{"not":%s}`, `{"if":%s}`, `{"then":%s}`, `{"else":%s}`, `{"additionalProperties":%s}`, `{"contains":%s}`, `{"unevaluatedProperties":%s}`, `{"propertyNames":%s}`} {
		check(t, domain.WireFormatClaude, wrapper, fixture{body: `{"tools":[{"name":"f","input_schema":` + fmt.Sprintf(wrapper, `{"title":"@@"}`) + `}]}`})
	}
}

func TestSchemaSyntaxIsImmutable(t *testing.T) {
	body := `{"tools":[{"name":"f","input_schema":{"type":"object","properties":{"x":{"type":"string","pattern":"^a b$","format":"email","$ref":"#/$defs/x"}},"required":["x"],"default":{"name":"data"}}}]}`
	d, _ := PrepareRequestDocument([]byte(body))
	seen := map[string]bool{}
	_, err := d.RedactFields(domain.WireFormatClaude, func(f Field) ([]domain.BodyEdit, error) { seen[f.Path] = f.Immutable; return nil, nil })
	prefix := "/tools/0/input_schema/"
	for _, p := range []string{"properties/x/~key", "properties/x/type", "properties/x/pattern", "properties/x/format", "properties/x/$ref", "required/0"} {
		if !seen[prefix+p] {
			t.Errorf("syntax unread or mutable: %s", p)
		}
	}
	if v, ok := seen[prefix+"default/name"]; !ok || v {
		t.Error("default is not text")
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, schema := range []string{`{"properties":{"@@":{}}}`, `{"pattern":"@@"}`, `{"required":["@@"]}`, `{"$ref":"@@"}`} {
		_, _, err := walkMasked(t, domain.WireFormatClaude, strings.ReplaceAll(`{"tools":[{"name":"f","input_schema":`+schema+`}]}`, "@@", secret))
		if err == nil {
			t.Errorf("syntax finding did not refuse: %s", schema)
		}
	}
}

func TestSchemaStructuresAreRead(t *testing.T) {
	d, _ := PrepareRequestDocument([]byte(`{"tools":[{"name":"f","input_schema":{"default":{"latitude":12,"longitude":34},"examples":[{"latitude":12,"longitude":34}]}}]}`))
	n := 0
	_, err := d.RedactFields(domain.WireFormatClaude, func(f Field) ([]domain.BodyEdit, error) {
		if f.Structure != "" {
			n++
		}
		return nil, nil
	})
	if err != nil || n != 2 {
		t.Fatalf("structures=%d err=%v", n, err)
	}
}

func TestSchemaKindsAndLegacyDependencies(t *testing.T) {
	for _, schema := range []string{
		`{"type":["string","null"],"format":"date-time","contentMediaType":"application/json","minLength":1,"maximum":100,"uniqueItems":true,"items":false}`,
		`{"dependencies":{"email":["first name","email"],"address":{"properties":{"city":{"type":"string"}}}}}`,
		`{"properties":{"x":{"type":"string"}},"items":[true,{"type":"number"}]}`,
	} {
		if _, _, err := walkMasked(t, domain.WireFormatClaude, `{"tools":[{"name":"f","input_schema":`+schema+`}]}`); err != nil {
			t.Errorf("valid schema refused: %s: %v", schema, err)
		}
	}
	for _, schema := range []string{`{"items":["name"]}`, `{"dependencies":{"x":"name"}}`, `{"dependencies":{"x":[1]}}`} {
		if _, _, err := walkMasked(t, domain.WireFormatClaude, `{"tools":[{"name":"f","input_schema":`+schema+`}]}`); err == nil {
			t.Errorf("invalid schema accepted: %s", schema)
		}
	}
}

func TestSchemaUnknownKeywordValues(t *testing.T) {
	check(t, domain.WireFormatClaude, "unknown keyword values", fixture{body: `{"tools":[{"name":"f","input_schema":{"x-text":"@@","x-list":["@@"],"x-object":{"value":"@@"},"x-number":12,"x-flag":true}}]}`})
	d, _ := PrepareRequestDocument([]byte(`{"tools":[{"name":"f","input_schema":{"x-point":{"latitude":12,"longitude":34}}}]}`))
	points := 0
	_, err := d.RedactFields(domain.WireFormatClaude, func(f Field) ([]domain.BodyEdit, error) {
		if f.Structure != "" {
			points++
		}
		if f.Path == "/tools/0/input_schema/x-point/~key" && !f.Immutable {
			t.Error("extension key must remain immutable")
		}
		return nil, nil
	})
	if err != nil || points != 1 {
		t.Fatalf("unknown keyword structure: %d %v", points, err)
	}
}

func TestUnknownToolTypeIsReadWhole(t *testing.T) {
	for _, format := range []domain.WireFormat{domain.WireFormatOpenAIChat, domain.WireFormatOpenAIResponses, domain.WireFormatClaude, domain.WireFormatGemini} {
		check(t, format, "future tool", fixture{body: `{"tools":[{"type":"future_tool","@@":{"signature":"@@","name":"@@"}}]}`})
	}
}

func TestResponsesTextOutsideSchemaIsRead(t *testing.T) {
	for _, typ := range []string{"text", "json_object", "json_schema"} {
		check(t, domain.WireFormatOpenAIResponses, typ, fixture{body: `{"text":{"format":{"type":"` + typ + `","extra":"@@"},"extra":"@@"}}`})
	}
	for _, typ := range []string{"text", "json_object"} {
		check(t, domain.WireFormatOpenAIResponses, typ+" extension", fixture{body: `{"text":{"format":{"type":"` + typ + `","name":"@@","schema":{"properties":{"@@":{"default":"@@"}}}}}}`})
	}
}

func TestToolsFragmentMatchesFullWalk(t *testing.T) {
	for _, tc := range []struct {
		format domain.WireFormat
		body   string
	}{
		{domain.WireFormatClaude, `{"model":"m","tools":[{"name":"f","input_schema":{"properties":{"x":{"default":"@@"}}}}],"messages":[]}`},
		{domain.WireFormatOpenAIResponses, `{"model":"m","tools":[{"type":"mcp","authorization":"credential","headers":{"X":"credential"},"server_description":"@@"},{"type":"function","name":"f","parameters":{"properties":{"x":{"default":"@@"}}}}],"input":[]}`},
	} {
		raw := []byte(tc.body)
		d, _ := PrepareRequestDocument(raw)
		var full, fragments []string
		_, err := d.RedactFields(tc.format, func(f Field) ([]domain.BodyEdit, error) {
			full = append(full, fmt.Sprintf("%s=%s:%v", f.Path, f.Text, f.Immutable))
			return nil, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		handled, err := VisitRequestFragments(t.Context(), tc.format, raw, func(f RequestFragment) error {
			_, err := f.RedactFields(tc.format, raw[f.Start:f.End], func(v Field) ([]domain.BodyEdit, error) {
				fragments = append(fragments, fmt.Sprintf("%s=%s:%v", f.Path()+v.Path, v.Text, v.Immutable))
				return nil, nil
			})
			return err
		})
		if !handled || err != nil || !reflect.DeepEqual(full, fragments) {
			t.Fatalf("handled=%v err=%v\nfull=%v\nfragments=%v", handled, err, full, fragments)
		}
	}
}
