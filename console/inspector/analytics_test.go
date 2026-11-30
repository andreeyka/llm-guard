package inspector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine"
)

func TestRuleAnalyticsHonourJournalPrivacy(t *testing.T) {
	store, err := journal.Open(filepath.Join(t.TempDir(), "j"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	fp := store.Fingerprint("ada@lab.test")
	now := time.Now()
	if err = store.Put(context.Background(), journal.Record{ID: "f1", Status: "masked", Revision: "r", Started: now, Finished: now,
		Hits: []journal.Hit{{ID: "q1", RuleID: "email", Direction: "request", Path: "/input", Original: "ada@lab.test", Value: fp}}}); err != nil {
		t.Fatal(err)
	}
	manager, err := rulesmgr.New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	spec := manager.Snapshot().Spec()
	spec.Budget = engine.DefaultBudget()
	policy, err := engine.Compile(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	costs := func() rulesmgr.Costs {
		c := policy.Costs()
		return rulesmgr.Costs{SampleRate: c.SampleRate, Calls: c.Calls, ObserveCalls: c.ObserveCalls, Rules: []rulesmgr.RuleCost{}}
	}
	call := func(h interface {
		ServeHTTP(w http.ResponseWriter, r *http.Request)
	}, method, path, body string) (int, string) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	open := legacyHandler(fixtureStore{}, nil, WithAnalytics(store, true, true), WithRuleControl(manager), WithRuleCosts(costs))
	private := legacyHandler(fixtureStore{}, nil, WithAnalytics(store, false, true))
	if code, body := call(open, "GET", "/api/v1/rules/email/analytics", ""); code != 200 || !strings.Contains(body, "ada@lab.test") || !strings.Contains(body, `"/input"`) {
		t.Fatal(code, body)
	}
	code, body := call(private, "GET", "/api/v1/rules/email/analytics", "")
	if code != 200 || strings.Contains(body, "ada@lab.test") || strings.Contains(body, `"/input"`) || !strings.Contains(body, fp) {
		t.Fatal(code, body)
	}
	if code, _ := call(private, "PUT", "/api/v1/rules/email/verdicts", `{"value":"`+fp+`","verdict":"false_positive"}`); code < 400 {
		t.Fatal("read-only console accepted a verdict")
	}
	if code, body := call(open, "PUT", "/api/v1/rules/email/verdicts", `{"value":"`+fp+`","verdict":"false_positive","flow":"f1","hit":"q1"}`); code != 200 {
		t.Fatal(code, body)
	}
	if code, _ := call(open, "PUT", "/api/v1/rules/email/verdicts", `{"value":"`+fp+`","verdict":"nope"}`); code != 400 {
		t.Fatal(code)
	}
	if code, body := call(open, "GET", "/api/v1/rule-report", ""); code != 200 || !strings.Contains(body, `"false_values":1`) || !strings.Contains(body, `"sample_rate":32`) {
		t.Fatal(code, body)
	}
}
