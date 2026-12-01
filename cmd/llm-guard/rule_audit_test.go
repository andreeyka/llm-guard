package main

import (
	"context"
	"encoding/json"
	"github.com/andreeyka/llm-guard/console"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/inspector"
	"github.com/andreeyka/llm-guard/console/rulehistory"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
)

func TestConsoleAuditHistory(t *testing.T) {
	historyDir := t.TempDir()
	if err := os.Chmod(historyDir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := rulehistory.Open(filepath.Join(historyDir, "history.db"))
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
		if method == "GET" {
			sep := "?"
			if strings.Contains(path, "?") {
				sep = "&"
			}
			path += sep + "schema=1&instance_id=local"
		} else {
			var b map[string]any
			if err := json.Unmarshal([]byte(body), &b); err != nil {
				t.Fatal(err)
			}
			b["schema"] = 1
			b["instance_id"] = "local"
			b["expected_revision"] = manager.Snapshot().Revision
			actor := "Борис"
			if browser {
				actor = "Аня %"
			}
			b["note"] = map[string]any{"reason": b["reason"], "label": actor}
			delete(b, "reason")
			if method == "DELETE" {
				src, _ := manager.Source("email")
				b["expected_version"] = src.Version
			}
			raw, _ := json.Marshal(b)
			body = string(raw)
		}
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		ctx, _ := console.WithPrincipal(context.Background(), console.Principal{Subject: "test-key", Model: console.ModelL, InstanceID: "local", Scopes: []console.Scope{console.ScopeRead, console.ScopeReveal, console.ScopeEdit}})
		req = req.WithContext(ctx)
		req.Header.Set("Content-Type", "application/json")

		req.RemoteAddr = "127.0.0.1:1042"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body.String())
		}
		return w
	}
	call("PUT", "/api/v1/rule-action?rule=email", `{"action":"observe","ttl_seconds":3600,"reason":"Проверка"}`, true)
	call("DELETE", "/api/v1/rule?rule=email", `{"reason":"Проверка завершена"}`, false)
	r := call("GET", "/api/v1/rule-history?rule=email", "", false)
	var page console.HistoryPage
	if err := json.Unmarshal(r.Body.Bytes(), &page); err != nil || len(page.Items) != 2 {
		t.Fatal(err, r.Body.String())
	}
	first, last := page.Items[1], page.Items[0]
	if first.Audit.Note.Label != "Аня %" || first.Audit.Note.Reason != "Проверка" || first.Audit.Remote != "127.0.0.1:1042" || first.AfterExpires == nil || time.Until(*first.AfterExpires) < 59*time.Minute {
		t.Fatalf("switch: %+v", first)
	}
	if last.Audit.Note.Label != "Борис" || last.Audit.Note.Reason != "Проверка завершена" || last.BeforeExpires == nil || last.AfterExpires != nil {
		t.Fatalf("reset: %+v", last)
	}
	call("POST", "/api/v1/exceptions", `{"exception":{"yaml":"value: public-demo"},"reason":"Демо"}`, true)
	r = call("GET", "/api/v1/rule-history", "", false)
	if err := json.Unmarshal(r.Body.Bytes(), &page); err != nil || len(page.Items) != 3 {
		t.Fatal(err, r.Body.String())
	}
	event := page.Items[0]
	if event.Target != "exceptions" || event.Audit.Note.Label != "Аня %" || event.Audit.Note.Reason != "Демо" ||
		event.Audit.Remote != "127.0.0.1:1042" || event.Before != "" || !strings.Contains(event.After, "public-demo") {
		t.Fatalf("exception: %+v", event)
	}
}
