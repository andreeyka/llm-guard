package inspector

import (
	"context"
	"encoding/json"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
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
	rules, err := view.Rules(journal.WithOriginals(context.Background()))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if r.ID == "email" && r.Revision == manager.Snapshot().Revision {
			if r.Category != "PII" || r.Action != "enforce" || r.Set != "pii" || r.Version == "" || len(r.Types) == 0 || !r.Active {
				t.Fatalf("catalog attributes missing: %+v", r)
			}
			yaml, e := view.RuleVersion(journal.WithOriginals(context.Background()), r.ID, r.Revision)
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
	bodySecret := "full-body-canary"
	body := journal.Body{Text: bodySecret + " " + raw, Available: true}
	r := journal.Record{ID: "old", Status: "passed", Path: "/" + raw, OriginalRequest: body, SentRequest: body, ClientResponse: body, ReceivedResponse: body, Hits: []journal.Hit{{ID: "q1", RuleID: "email", Path: raw, Original: raw, Replacement: "[dlp:x]"}}}
	h := legacyHandler(PrivateView{fixtureStore{record: r}}, func() Status { return Status{} })
	for _, route := range []string{"/api/v1/flows/old", "/api/v1/flows/old/bodies/original_request", "/api/v1/flows/old/bodies/client_response",
		"/api/v1/flows/old/conversation/original_request", "/api/v1/rules/email/hits", "/api/v1/flows"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", route, nil))
		if w.Code != 200 || strings.Contains(w.Body.String(), raw) || strings.Contains(w.Body.String(), bodySecret) {
			t.Fatal(route, w.Code, w.Body.String())
		}
	}

	// MetadataView hides stored bodies while allowing disclosed finding values
	// and replacements unless PrivateView also wraps the reader.
	m := r
	m.Path, m.Hits = "/v1/chat", []journal.Hit{{ID: "q1", RuleID: "email", Path: "/input", Original: raw, Replacement: "[dlp:x]"}}
	mh := legacyHandler(MetadataView{fixtureStore{record: m}}, func() Status { return Status{} })
	for _, route := range []string{"/api/v1/flows/old", "/api/v1/flows/old/bodies/original_request", "/api/v1/flows/old/bodies/client_response",
		"/api/v1/flows/old/conversation/original_request", "/api/v1/rules/email/hits"} {
		w := httptest.NewRecorder()
		mh.ServeHTTP(w, httptest.NewRequest("GET", route, nil))
		if w.Code != 200 || strings.Contains(w.Body.String(), bodySecret) {
			t.Fatal(route, w.Code, w.Body.String())
		}
		if (route == "/api/v1/flows/old" || route == "/api/v1/rules/email/hits") && (!strings.Contains(w.Body.String(), raw) || !strings.Contains(w.Body.String(), "[dlp:x]")) {
			t.Fatalf("metadata view hid disclosed finding values on %s: %s", route, w.Body.String())
		}
	}
	if rec, err := (MetadataView{fixtureStore{record: m}}).Flow(journal.WithoutOriginals(t.Context()), "old"); err != nil || rec.Hits[0].Original != "" || rec.Hits[0].Replacement != "[dlp:x]" {
		t.Fatalf("undisclosed metadata view leaked original: %+v %v", rec, err)
	}
	if rec, err := (MetadataView{PrivateView{fixtureStore{record: m}}}).Flow(journal.WithOriginals(t.Context()), "old"); err != nil || rec.Hits[0].Original != "" {
		t.Fatalf("private+metadata view leaked original: %+v %v", rec, err)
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
	rules, err := WithCatalog(removedRule{}, manager).Rules(journal.WithOriginals(context.Background()))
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
	h := legacyHandler(WithCatalog(fixtureStore{}, manager), nil, WithRuleControl(manager))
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
	rules, _ := WithCatalog(fixtureStore{}, manager).Rules(journal.WithOriginals(context.Background()))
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
	plain := legacyHandler(WithCatalog(fixtureStore{}, manager), nil)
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
	h := legacyHandler(WithCatalog(fixtureStore{}, manager), nil, WithRuleControl(manager), WithRuleStatus(manager.Status))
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

func TestSwitchOptions(t *testing.T) {
	do, manager := editorHandler(t, journal.Record{})
	original := manager.Snapshot()
	for _, route := range []string{"/api/v1/rule-actions", "/api/v1/rules/email/action"} {
		for _, duration := range []any{nil, "", "hour", "59s", "721h"} {
			req := map[string]any{"action": "disabled", "for": duration}
			if route == "/api/v1/rule-actions" {
				req["ids"] = []string{"email"}
			}
			if code, _ := do("PUT", route, req); code != 400 {
				t.Fatalf("%s duration %v: %d", route, duration, code)
			}
		}
	}
	for _, tc := range []struct{ actor, reason, action, duration string }{
		{strings.Repeat("я", 65), "", "observe", "1h"},
		{"Иван\tИванов", "", "observe", "1h"},
		{"", strings.Repeat("я", 501), "observe", "1h"},
		{"", "", "enforce", "1h"},
	} {
		if code, _ := do("PUT", "/api/v1/rules/email/action", map[string]string{"action": tc.action, "reason": tc.reason, "for": tc.duration}, "X-LLM-Guard-Actor", tc.actor); code != 400 {
			t.Fatal(tc, code)
		}
	}
	if manager.Snapshot() != original {
		t.Fatal("invalid options changed catalog")
	}
	if code, _ := do("PUT", "/api/v1/rule-actions", map[string]any{"action": "observe", "ids": []string{"email"}, "for": "1m", "reason": strings.Repeat("я", 500)}, "X-LLM-Guard-Actor", strings.Repeat("я", 64)); code != 200 {
		t.Fatal(code)
	}
}

func TestRuleListExposesActiveDeadlines(t *testing.T) {
	manager, err := rulesmgr.New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	h := legacyHandler(WithCatalog(fixtureStore{}, manager), nil, WithRuleControl(manager))
	call := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		return w
	}
	for _, temporary := range []bool{true, false} {
		body := `{"action":"observe","for":"720h"}`
		if !temporary {
			body = `{"action":"observe"}`
		}
		call("PUT", "/api/v1/rules/email/action", body)
		var rows []journal.Rule
		if err := json.Unmarshal(call("GET", "/api/v1/rules", "").Body.Bytes(), &rows); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, row := range rows {
			if row.ID == "email" {
				found = true
				if (row.Expires != nil) != temporary {
					t.Fatalf("temporary %v: %+v", temporary, row)
				}
			} else if row.Expires != nil {
				t.Fatalf("unexpected deadline for %s", row.ID)
			}
		}
		if !found {
			t.Fatal("email absent")
		}
	}
}
