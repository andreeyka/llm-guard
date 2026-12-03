package detect

import (
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

func TestExceptionsAcrossEngines(t *testing.T) {
	var c catalog.Catalog
	err := c.Apply(catalog.LayerFile{Name: "local.yaml", Data: []byte(`version: 4
rules:
  - id: active
    category: PII
    action: enforce
    pattern: '(?P<v>INV-[0-9]+)'
    layout: {value: v, parts: [{hide: {capture: $value, type: asset_id}}]}
  - id: observed
    category: PII
    action: observe
    pattern: '(?P<v>INV-[0-9]+)'
    layout: {value: v, parts: [{hide: {capture: $value, type: asset_id}}]}
exceptions:
  - {value: inv-40}
  - {value: '41', rules: [active], types: [asset_id]}
  - {pattern: '^INV-42$', rules: [observed]}
  - {pattern: '43$', types: [phone]}
  - {pattern: '44$', types: [asset_id]}
`)})
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	text := "INV-40 INV-41 INV-42 INV-43 INV-44"
	checkParts(t, e, text, "asset_id=INV-42", "asset_id=INV-43")
	checkParts(t, e.Observer(), text, "asset_id=INV-41", "asset_id=INV-43")
}

func TestScopedExceptions(t *testing.T) {
	var c catalog.Catalog
	err := c.Apply(catalog.LayerFile{Name: "local.yaml", Data: []byte(`version: 4
rules:
  - id: inventory
    category: PII
    action: enforce
    pattern: INV-[0-9]+
    layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}
exceptions:
  - {value: INV-41, endpoints: [team-*], paths: ['/messages/*/content']}
  - {pattern: '^INV-42$', types: [asset_id], rules: [inventory], endpoints: [team-*]}
`)})
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	if !e.HasScope() {
		t.Fatal("scan cache must account for scoped exceptions")
	}
	const sample = "INV-41 INV-42"
	for _, tc := range []struct {
		endpoint, path string
		findings       int
	}{
		{"team-us", "/messages/0/content", 0},
		{"team-us", "/messages/0/name", 1},
		{"compatible", "/messages/0/content", 2},
		{"", "", 2},
	} {
		res, err := e.DetectField(t.Context(), sample, &domain.WorkBudget{}, FieldContext{Endpoint: tc.endpoint, Path: tc.path})
		if err != nil || len(res.Findings) != tc.findings {
			t.Errorf("endpoint %q, path %q: got %v, %v", tc.endpoint, tc.path, res.Findings, err)
		}
	}
	checkParts(t, e, sample, "asset_id=INV-41", "asset_id=INV-42")
}

func TestExceptionUsesLayoutValue(t *testing.T) {
	c, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	c.Rules = []catalog.Rule{c.Rules[c.Index("email")]}
	err = c.Apply(catalog.LayerFile{Name: "local.yaml", Data: []byte(`version: 4
exceptions:
  - {value: ada@lab.test}
  - {value: leo@lab.test, types: [domain_name]}
  - {pattern: '^lab\.test$'}
`)})
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	checkParts(t, e, "ada@lab.test leo@lab.test joe@lab.test", "email_local_part=leo", "email_local_part=joe", "domain_name=lab.test")
}

func TestExceptionHonorsStructuredTypesAndIndependentFindings(t *testing.T) {
	var c catalog.Catalog
	err := c.Apply(catalog.LayerFile{Name: "local.yaml", Data: []byte(`version: 4
rules:
  - id: endpoint
    category: PII
    action: enforce
    pattern: '[a-z0-9.]+:[0-9]+'
    layout: {value: $match, format: host_port, fields: {host: {type: domain_name}, port: {type: port}}}
  - id: fixture
    category: PII
    action: enforce
    pattern: 'node|else'
    layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}
exceptions:
  - {value: '192.0.2.1:443', types: [ip_address]}
  - {value: 'node:443', types: [domain_name], rules: [endpoint]}
  - {pattern: '^else:443$', types: [domain_name, port], rules: [endpoint]}
`)})
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	checkParts(t, e, "192.0.2.1:443", "port=443")
	checkParts(t, e, "node:443", "asset_id=node", "port=443")
	checkParts(t, e, "else:443", "asset_id=else")
	result, err := e.Detect(t.Context(), "else:443")
	if err != nil || len(result.Lost) != 0 {
		t.Fatalf("exempt candidates appeared in shadowed analytics: %v, %v", result.Lost, err)
	}
}
