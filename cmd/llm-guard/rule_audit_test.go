package main

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/inspector"
	"github.com/andreeyka/llm-guard/console/rulehistory"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
)

func TestConsoleAuditHistory(t *testing.T) {
	store, err := rulehistory.Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	manager, err := rulesmgr.NewWithEndpoints(t.TempDir(), false, t.TempDir(), false, recordRuleChange(store))
	if err != nil {
		t.Fatal(err)
	}
	h := inspector.NewHandler(nil, nil, inspector.WithRuleControl(manager), inspector.WithRuleHistory(store))
	call := func(method, path, body string, browser bool) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if browser {
			req.Header.Set("X-LLM-Guard-Actor-Encoding", "percent")
			req.Header.Set("X-LLM-Guard-Actor", url.PathEscape(" Аня % "))
		} else {
			req.Header.Set("X-LLM-Guard-Actor", " Борис ")
		}
		req.RemoteAddr = "127.0.0.1:1042"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body.String())
		}
		return w
	}
	call("PUT", "/api/v1/rules/email/action", `{"action":"observe","for":"1h","reason":"Проверка"}`, true)
	call("DELETE", "/api/v1/rules/email", `{"reason":"Проверка завершена"}`, false)
	r := call("GET", "/api/v1/rule-history?rule=email", "", false)
	var page rulehistory.Page
	if err := json.Unmarshal(r.Body.Bytes(), &page); err != nil || len(page.Items) != 2 {
		t.Fatal(err, r.Body.String())
	}
	first, last := page.Items[1], page.Items[0]
	if first.Actor != "Аня %" || first.Reason != "Проверка" || first.Remote != "127.0.0.1:1042" || first.AfterExpires == nil || time.Until(*first.AfterExpires) < 59*time.Minute {
		t.Fatalf("switch: %+v", first)
	}
	if last.Actor != "Борис" || last.Reason != "Проверка завершена" || last.BeforeExpires == nil || last.AfterExpires != nil {
		t.Fatalf("reset: %+v", last)
	}
	call("POST", "/api/v1/exceptions", `{"exception":{"value":"public-demo"},"reason":"Демо"}`, true)
	r = call("GET", "/api/v1/rule-history", "", false)
	if err := json.Unmarshal(r.Body.Bytes(), &page); err != nil || len(page.Items) != 3 {
		t.Fatal(err, r.Body.String())
	}
	event := page.Items[0]
	if event.Target != "exceptions" || event.Actor != "Аня %" || event.Reason != "Демо" ||
		event.Remote != "127.0.0.1:1042" || event.Before != "" || !strings.Contains(event.After, "public-demo") {
		t.Fatalf("exception: %+v", event)
	}
}
