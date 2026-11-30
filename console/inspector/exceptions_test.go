package inspector

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/console/rulesmgr"
)

func TestExceptionEndpoints(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "team.yaml"), []byte("version: 2\nexceptions: [{value: project, note: public}]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	m, err := rulesmgr.New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	var change rulesmgr.Change
	m.OnChange(func(c rulesmgr.Change) { change = c })
	read := legacyHandler(nil, nil, WithExceptions(m.Exceptions))
	write := legacyHandler(nil, nil, WithRuleControl(m))
	call := func(h http.Handler, method, body, origin, media string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "/api/v1/exceptions", strings.NewReader(body))
		r.Header.Set("Content-Type", media)
		r.Header.Set("Origin", origin)
		r.Header.Set("X-LLM-Guard-Actor", "Ada")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	list := func() []rulesmgr.ExceptionEntry {
		t.Helper()
		w := call(read, "GET", "", "", "")
		var entries []rulesmgr.ExceptionEntry
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &entries) != nil {
			t.Fatalf("list %d %s", w.Code, w.Body)
		}
		return entries
	}
	if rows := list(); len(rows) != 1 || rows[0].Console || rows[0].Note != "public" {
		t.Fatalf("project entries: %+v", rows)
	}
	const entry = `{"exception":{"pattern":"^DEMO-","types":["asset_id"],"note":"demo"},"reason":"test case"}`
	for _, method := range []string{"POST", "DELETE"} {
		if w := call(read, method, entry, "", "application/json"); w.Code < 400 {
			t.Fatal("write in read mode", method)
		}
		if w := call(write, method, entry, "https://elsewhere.example", "application/json"); w.Code != 403 {
			t.Fatal(method, w.Code)
		}
		if w := call(write, method, entry, "", "text/plain"); w.Code != 415 {
			t.Fatal(method, w.Code)
		}
	}
	for _, malformed := range []string{
		`{"value":"", "pattern":"^fixture$"}`,
		`{"value":"fixture", "rules":null}`,
		`{"value":"fixture", "types":["unknown"]}`,
	} {
		if w := call(write, "POST", `{"exception":`+malformed+`}`, "", "application/json"); w.Code != 422 || !strings.Contains(w.Body.String(), "exceptions[0]") {
			t.Fatal("invalid exception", w.Code, w.Body)
		}
	}
	if w := call(write, "POST", entry, "", "application/json"); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if rows := list(); len(rows) != 2 || !rows[1].Console || rows[1].Pattern != "^DEMO-" {
		t.Fatalf("console entries: %+v", rows)
	}
	if change.Actor != "Ada" || change.Reason != "test case" || change.Remote == "" {
		t.Fatal(change.Audit)
	}
	if w := call(write, "POST", entry, "", "application/json"); w.Code != 409 {
		t.Fatal("duplicate", w.Code)
	}
	if w := call(write, "DELETE", `{"exception":{"value":"project","note":"public"}}`, "", "application/json"); w.Code < 400 {
		t.Fatal("removed project entry")
	}
	if w := call(write, "DELETE", entry, "", "application/json"); w.Code != 200 || len(list()) != 1 {
		t.Fatal("delete", w.Code, w.Body)
	}
}
