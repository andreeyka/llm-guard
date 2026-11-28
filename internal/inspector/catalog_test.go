package inspector

import (
	"context"
	"llm-guard/internal/journal"
	"llm-guard/internal/rulesmgr"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCurrentRuleBeforeFirstExchange(t *testing.T) {
	manager, err := rulesmgr.New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	view := WithCatalog(fixtureStore{}, manager)
	rules, err := view.Rules(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if r.ID == "email" && r.Revision == manager.Snapshot().Revision {
			if r.Category != "PII" || r.Action != "enforce" || r.Set != "pii" || r.Version == "" || len(r.Types) == 0 || !r.Active {
				t.Fatalf("catalog attributes missing: %+v", r)
			}
			yaml, e := view.RuleVersion(context.Background(), r.ID, r.Revision)
			if e != nil || !strings.Contains(yaml, "email") {
				t.Fatal(e, yaml)
			}
			return
		}
	}
	t.Fatal("current email rule missing")
}

func TestPrivateViewHidesOlderOriginals(t *testing.T) {
	raw := "ada@lab.test"
	body := journal.Body{Text: raw, Available: true}
	r := journal.Record{ID: "old", Status: "passed", Path: "/" + raw, OriginalRequest: body, SentRequest: body, ClientResponse: body, ReceivedResponse: body, Hits: []journal.Hit{{ID: "q1", RuleID: "email", Path: raw, Original: raw}}}
	// Metadata mode keeps field paths; the private view hides them as well.
	m := r
	m.Path, m.Hits = "/v1/chat", []journal.Hit{{ID: "q1", RuleID: "email", Path: "/input", Original: raw}}
	for _, view := range []Reader{PrivateView{fixtureStore{record: r}}, MetadataView{fixtureStore{record: m}}} {
		h := NewHandler(view, func() Status { return Status{} })
		for _, route := range []string{"/api/v1/flows/old", "/api/v1/flows/old/bodies/original_request", "/api/v1/flows/old/bodies/client_response",
			"/api/v1/flows/old/conversation/original_request", "/api/v1/rules/email/hits"} {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", route, nil))
			if w.Code != 200 || strings.Contains(w.Body.String(), raw) {
				t.Fatal(route, w.Code, w.Body.String())
			}
		}
	}
	// The private view keeps the path hidden in listings as well.
	w := httptest.NewRecorder()
	NewHandler(PrivateView{fixtureStore{record: r}}, nil).ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/flows", nil))
	if w.Code != 200 || strings.Contains(w.Body.String(), raw) {
		t.Fatal(w.Code, w.Body.String())
	}
}

// removedRule is a journal that remembers a rule absent from the current catalog.
type removedRule struct{ fixtureStore }

func (removedRule) Rules(context.Context) ([]journal.Rule, error) {
	return []journal.Rule{{ID: "legacy_token", Revision: "old", Count: 3}}, nil
}
func (removedRule) RuleVersion(_ context.Context, rule, revision string) (string, error) {
	return "id: legacy_token\ncategory: SECRETS\naction: disabled\ntitle: Old token\norigin: custom\n", nil
}

func TestRemovedRuleKeepsLastAttributes(t *testing.T) {
	manager, err := rulesmgr.New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := WithCatalog(removedRule{}, manager).Rules(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if r.ID == "legacy_token" {
			if r.Active || r.Revision != "old" || r.Category != "SECRETS" || r.Action != "disabled" || r.Title != "Old token" {
				t.Fatalf("%+v", r)
			}
			return
		}
	}
	t.Fatal("removed rule missing")
}

func TestConsoleSwitchesRule(t *testing.T) {
	manager, err := rulesmgr.New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(WithCatalog(fixtureStore{}, manager), nil, WithRuleControl(manager))
	put := func(path, body string, header ...string) int {
		r := httptest.NewRequest("PUT", path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		for i := 0; i < len(header); i += 2 {
			r.Header.Set(header[i], header[i+1])
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for _, tc := range []struct {
		path, body string
		header     []string
		code       int
	}{
		{"/api/v1/rules/email/action", `{"action":"disabled"}`, []string{"Sec-Fetch-Site", "cross-site"}, 403},
		{"/api/v1/rules/email/action", `{"action":"disabled"}`, []string{"Origin", "https://evil.test"}, 403},
		{"/api/v1/rules/email/action", `{"action":"disabled"}`, []string{"Content-Type", "text/plain"}, 415},
		{"/api/v1/rules/email/action", `{"action":"off"}`, nil, 400},
		{"/api/v1/rules/email/action", `{"action":"disabled","extra":1}`, nil, 400},
		{"/api/v1/rules/absent/action", `{"action":"disabled"}`, nil, 404},
	} {
		if code := put(tc.path, tc.body, tc.header...); code != tc.code {
			t.Fatalf("%s %s %v: %d, want %d", tc.path, tc.body, tc.header, code, tc.code)
		}
	}
	if strings.Contains(manager.Snapshot().RuleYAML["email"], "action: disabled") {
		t.Fatal("rejected request changed the rule")
	}
	if code := put("/api/v1/rules/email/action", `{"action":"disabled"}`, "Sec-Fetch-Site", "same-origin", "Origin", "http://example.com"); code != 200 {
		t.Fatal(code)
	}
	rules, _ := WithCatalog(fixtureStore{}, manager).Rules(context.Background())
	for _, r := range rules {
		if r.ID == "email" && (r.Action != "disabled" || r.Configured != "enforce") {
			t.Fatalf("%+v", r)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/status", nil))
	if !strings.Contains(w.Body.String(), `"rule_control":true`) {
		t.Fatal(w.Body.String())
	}
	// Without the option the console stays read-only.
	plain := NewHandler(WithCatalog(fixtureStore{}, manager), nil)
	r := httptest.NewRequest("PUT", "/api/v1/rules/email/action", strings.NewReader(`{"action":"enforce"}`))
	r.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	plain.ServeHTTP(w, r)
	if w.Code < 400 || !strings.Contains(manager.Snapshot().RuleYAML["email"], "action: disabled") {
		t.Fatal(w.Code)
	}
}

func TestConsoleBulkReloadAndStatus(t *testing.T) {
	dir := t.TempDir()
	manager, err := rulesmgr.New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(WithCatalog(fixtureStore{}, manager), nil, WithRuleControl(manager), WithRuleStatus(manager.Status))
	call := func(method, path, body string) (int, string) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	if code, body := call("PUT", "/api/v1/rule-actions", `{"ids":["email","absent"],"action":"disabled"}`); code != 404 || !strings.Contains(body, `"unknown"`) {
		t.Fatal(code, body)
	}
	if code, _ := call("PUT", "/api/v1/rule-actions", `{"ids":[],"action":"disabled"}`); code != 400 {
		t.Fatal(code)
	}
	if code, body := call("PUT", "/api/v1/rule-actions", `{"ids":["email","phone_international"],"action":"disabled"}`); code != 200 {
		t.Fatal(code, body)
	}
	if len(manager.Snapshot().Configured) != 2 {
		t.Fatal(manager.Snapshot().Configured)
	}
	if err = os.WriteFile(filepath.Join(dir, "local.yaml"), []byte("version: 2\nrules:\n  - {id: email, override: true, colour: red}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if code, body := call("GET", "/api/v1/rule-status", ""); code != 200 || !strings.Contains(body, `"rules/local.yaml"`) {
		t.Fatal(code, body)
	}
	code, body := call("POST", "/api/v1/rule-reload", `{}`)
	if code != 200 || !strings.Contains(body, `"file":"local.yaml"`) || !strings.Contains(body, `"field":"colour"`) {
		t.Fatal(code, body)
	}
}
