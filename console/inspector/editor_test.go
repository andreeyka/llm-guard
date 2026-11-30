package inspector

import (
	"encoding/json"
	"github.com/andreeyka/llm-guard/console/evaluation/evaluationtest"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const inventoryRule = `{"id":"inventory","origin":"custom","category":"PII","action":"enforce","pattern":"INV-[0-9]{4,}",` +
	`"layout":{"value":"$match","parts":[{"hide":{"capture":"$value","type":"asset_id"}}]}}`

func editorHandler(t *testing.T, record journal.Record, opts ...Option) (func(method, path string, body any, header ...string) (int, map[string]any), *rulesmgr.Manager) {
	t.Helper()
	manager, err := rulesmgr.New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	h := legacyHandler(WithCatalog(fixtureStore{record: record}, manager), nil, append([]Option{WithRuleControl(manager)}, opts...)...)
	return func(method, path string, body any, header ...string) (int, map[string]any) {
		var raw string
		if body != nil {
			b, _ := json.Marshal(body)
			raw = string(b)
		}
		r := httptest.NewRequest(method, path, strings.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		for i := 0; i < len(header); i += 2 {
			r.Header.Set(header[i], header[i+1])
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}, manager
}

func TestEditorDraftPreviewsSample(t *testing.T) {
	do, manager := editorHandler(t, journal.Record{}, WithEvaluation(evaluationtest.Service(t)))
	before := manager.Snapshot()
	code, out := do("POST", "/api/v1/rule-drafts", map[string]any{"source": inventoryRule, "sample": "ticket INV-12345, mail ada@lab.example.org"})
	if code != 200 || out["error"] != nil {
		t.Fatal(code, out)
	}
	var rules []string
	for _, s := range out["segments"].([]any) {
		// One rule may hide several parts of a value, as email does.
		if r := s.(map[string]any)["rule"]; r != nil && (len(rules) == 0 || rules[len(rules)-1] != r) {
			rules = append(rules, r.(string))
		}
	}
	if strings.Join(rules, ",") != "inventory,email" {
		t.Fatal(rules)
	}
	if !strings.Contains(out["yaml"].(string), "pattern: INV-[0-9]{4,}") || out["model"].(map[string]any)["id"] != "inventory" {
		t.Fatal(out)
	}
	if manager.Snapshot() != before {
		t.Fatal("draft changed the catalog")
	}
	// A broken draft still answers 200 with a pointed error and the parsed model.
	code, out = do("POST", "/api/v1/rule-drafts", map[string]any{"source": strings.Replace(inventoryRule, "[0-9]", "[0-9", 1), "sample": "x"})
	e, _ := out["error"].(map[string]any)
	if code != 200 || e == nil || e["field"] != "pattern" || out["model"] == nil {
		t.Fatal(code, out)
	}
}

func TestEditorSavesAndResets(t *testing.T) {
	do, manager := editorHandler(t, journal.Record{}, WithEvaluation(evaluationtest.Service(t)))
	if code, _ := do("PUT", "/api/v1/rules/inventory", map[string]any{"source": inventoryRule, "create": true}, "Sec-Fetch-Site", "cross-site"); code != 403 {
		t.Fatal(code)
	}
	if code, _ := do("PUT", "/api/v1/rules/other", map[string]any{"source": inventoryRule, "create": true}); code != 409 {
		t.Fatal(code)
	}
	code, out := do("PUT", "/api/v1/rules/inventory", map[string]any{"source": inventoryRule, "create": true})
	if code != 200 || out["console"] != true {
		t.Fatal(code, out)
	}
	if _, ok := manager.Snapshot().Sources["inventory"]; !ok {
		t.Fatal("not applied")
	}
	if code, _ = do("PUT", "/api/v1/rules/inventory", map[string]any{"source": inventoryRule, "create": true}); code != 409 {
		t.Fatal(code)
	}
	code, out = do("GET", "/api/v1/rules/email/source", nil)
	if code != 200 || out["builtin"] != true || out["editable"] != true || out["model"].(map[string]any)["id"] != "email" {
		t.Fatal(code, out)
	}
	if code, _ = do("DELETE", "/api/v1/rules/email", nil); code != 409 {
		t.Fatal("reset of an untouched built-in", code)
	}
	if code, _ = do("DELETE", "/api/v1/rules/inventory", nil); code != 200 {
		t.Fatal(code)
	}
	if code, _ = do("GET", "/api/v1/rules/inventory/source", nil); code != 404 {
		t.Fatal(code)
	}
	code, out = do("GET", "/api/v1/rule-schema", nil)
	if code != 200 || len(out["types"].([]any)) == 0 || len(out["checks"].([]any)) < 30 {
		t.Fatal(code, out)
	}
}

func TestEditorBacktestReplaysJournal(t *testing.T) {
	body := `{"model":"m","messages":[{"role":"user","content":"order INV-12345 for ada@lab.example.org"}]}`
	record := journal.Record{ID: "flow1", Format: "openai-chat", OriginalRequest: journal.Body{Text: body, Available: true}}
	do, _ := editorHandler(t, record, WithEvaluation(evaluationtest.Service(t)))
	code, out := do("POST", "/api/v1/rule-drafts/backtest", map[string]any{"source": inventoryRule})
	if code != 200 || out["available"] != true || out["flows"].(float64) != 1 {
		t.Fatal(code, out)
	}
	rule := out["rule"].(map[string]any)
	added := out["added"].([]any)
	if rule["before"].(float64) != 0 || rule["after"].(float64) != 1 || len(added) != 1 || added[0].(map[string]any)["text"] != "INV-12345" {
		t.Fatal(out)
	}
	// Without originals the private view leaves nothing to replay.
	manager, _ := rulesmgr.New(t.TempDir(), false)
	h := legacyHandler(PrivateView{WithCatalog(fixtureStore{record: record}, manager)}, nil, WithRuleControl(manager), WithEvaluation(evaluationtest.Service(t)))
	r := httptest.NewRequest("POST", "/api/v1/rule-drafts/backtest", strings.NewReader(`{"source":`+mustJSON(inventoryRule)+`}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"available":false`) || strings.Contains(w.Body.String(), "INV-12345") {
		t.Fatal(w.Code, w.Body.String())
	}
}

func mustJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestEditorDraftInObserveMode(t *testing.T) {
	do, manager := editorHandler(t, journal.Record{}, WithEvaluation(evaluationtest.Service(t)))
	source := strings.Replace(inventoryRule, `"action":"enforce"`, `"action":"observe"`, 1)
	code, out := do("POST", "/api/v1/rule-drafts", map[string]any{"source": source, "sample": "ticket INV-12345"})
	if code != 200 || out["error"] != nil {
		t.Fatal(code, out)
	}
	observed := out["observed"].([]any)
	if len(observed) != 1 || observed[0].(map[string]any)["rule"] != "inventory" {
		t.Fatal(out)
	}
	for _, s := range out["segments"].([]any) {
		if s.(map[string]any)["rule"] != nil {
			t.Fatal("an observed match is shown as masked", out)
		}
	}
	if code, _ = do("PUT", "/api/v1/rules/email/action", map[string]any{"action": "observe"}); code != 200 {
		t.Fatal(code)
	}
	if !strings.Contains(manager.Snapshot().RuleYAML["email"], "action: observe") {
		t.Fatal(manager.Snapshot().RuleYAML["email"])
	}
}

func TestEditorBacktestScope(t *testing.T) {
	const body = `{"messages":[{"content":"INV-12345"},{"content":"INV-12345"}]}`
	record := journal.Record{ID: "flow1", Endpoint: "team", Format: "openai-chat", OriginalRequest: journal.Body{Text: body, Available: true}}
	do, manager := editorHandler(t, record, WithEvaluation(evaluationtest.Service(t)))
	source := strings.Replace(inventoryRule, `"layout":`, `"scope":{"endpoints":["team"],"paths":["/messages/1/content"]},"layout":`, 1)
	if _, err := manager.SaveRule([]byte(source), ""); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		source          string
		after, observed float64
	}{
		{source, 1, 0}, {strings.Replace(source, `"team"`, `"other"`, 1), 0, 0},
		{strings.Replace(source, `"enforce"`, `"observe"`, 1), 0, 1},
	} {
		code, out := do("POST", "/api/v1/rule-drafts/backtest", map[string]any{"source": tc.source, "replaces": "inventory"})
		delta, _ := out["rule"].(map[string]any)
		obs, _ := delta["observed"].(float64)
		if code != 200 || delta["before"] != float64(1) || delta["after"] != tc.after || obs != tc.observed {
			t.Fatalf("%d: %v", code, out)
		}
		if tc.after == 0 && out["gone"].([]any)[0].(map[string]any)["path"] != "/messages/1/content" {
			t.Fatal(out)
		}
	}
	code, out := do("POST", "/api/v1/rule-drafts", map[string]any{"source": source, "replaces": "inventory", "sample": "INV-12345"})
	if code != 200 || out["segments"].([]any)[0].(map[string]any)["rule"] != "inventory" {
		t.Fatal(code, out)
	}
}

// The editor schema now comes from the engine's registries; it keeps the
// shape the form relies on: type categories, check groups, macro patterns
// and the layout grammars with their field roles.
func TestEditorSchemaFromEngineRegistries(t *testing.T) {
	do, _ := editorHandler(t, journal.Record{}, WithEvaluation(evaluationtest.Service(t)))
	code, out := do("GET", "/api/v1/rule-schema", nil)
	if code != 200 {
		t.Fatal(code, out)
	}
	var s ruleSchema
	b, _ := json.Marshal(out)
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	categories := map[string]bool{}
	for _, c := range s.Categories {
		categories[c.ID] = true
	}
	for _, ty := range s.Types {
		if !categories[ty.Category] {
			t.Fatalf("type %s has category %q", ty.ID, ty.Category)
		}
	}
	groups := map[string]int{}
	for _, c := range s.Checks {
		groups[c.Group]++
	}
	if groups["value"] == 0 || groups["context"] == 0 || groups["recover"] == 0 || len(groups) != 3 {
		t.Fatalf("check groups %v", groups)
	}
	for _, m := range s.Macros {
		if !strings.HasPrefix(m.ID, "{{") || !strings.HasSuffix(m.ID, "}}") {
			t.Fatalf("macro %q", m.ID)
		}
	}
	// The engine's template registry is the source; the schema relays it whole.
	if len(s.Formats) != 10 || !reflect.DeepEqual(s.Formats["host_port"], []string{"host", "port"}) || !slices.Contains(s.Formats["uri"], "query.*") {
		t.Fatalf("formats %v", s.Formats)
	}
	if !slices.Contains(s.Endpoints, "compatible") || s.RulesFile == "" {
		t.Fatal(s.Endpoints, s.RulesFile)
	}
	// Without an engine the schema is unavailable, not empty.
	plain, _ := editorHandler(t, journal.Record{})
	if code, _ := plain("GET", "/api/v1/rule-schema", nil); code != 501 {
		t.Fatal("schema without engine:", code)
	}
}
