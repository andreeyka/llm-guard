package inspector

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"llm-guard/internal/journal"
)

type fixtureStore struct {
	record journal.Record
}

func (s fixtureStore) Flow(_ context.Context, id string) (journal.Record, error) {
	if id == s.record.ID {
		return s.record, nil
	}
	return journal.Record{}, sql.ErrNoRows
}
func (s fixtureStore) List(_ context.Context, limit, offset int) ([]journal.Record, error) {
	if offset > 0 {
		return nil, nil
	}
	return []journal.Record{s.record}, nil
}
func (s fixtureStore) Hits(_ context.Context, rule string, limit, offset int) ([]journal.Hit, error) {
	if rule != "email" || offset > 0 {
		return nil, nil
	}
	return s.record.Hits, nil
}
func (fixtureStore) Rules(context.Context) ([]journal.Rule, error) {
	return []journal.Rule{{ID: "email", Revision: "r2", LastHit: "hit2", LastFlow: "flow1", Count: 2}}, nil
}
func (fixtureStore) RuleVersion(_ context.Context, rule, revision string) (string, error) {
	if rule == "email" && revision == "r1" {
		return "id: email\nrevision: r1", nil
	}
	return "", sql.ErrNoRows
}

func TestInspectorReadOnly(t *testing.T) {
	store := fixtureStore{journal.Record{ID: "flow1", Path: "/v1/responses", OriginalRequest: journal.Body{Text: "synthetic-body", Available: true}, Hits: []journal.Hit{{ID: "hit2", FlowID: "flow1", RuleID: "email", Revision: "r1"}}}}
	handler := NewHandler(store, func() uint64 { return 7 })
	for _, tc := range []struct {
		path     string
		code     int
		contains string
	}{
		{"/", 200, "<html"}, {"/api/flows", 200, "flow1"}, {"/api/flows?offset=1", 200, "[]"},
		{"/api/flows?offset=-1", 400, ""}, {"/api/flows?limit=0", 400, ""},
		{"/api/flows/flow1", 200, "synthetic-body"}, {"/api/flows/expired", 404, ""},
		{"/api/rules", 200, "hit2"}, {"/api/rules/email/hits", 200, "flow1"},
		{"/api/rules/other/hits", 200, "[]"}, {"/api/rules/email/versions/r1", 200, "revision: r1"},
		{"/api/rules/email/versions/missing", 404, ""}, {"/missing", 404, ""},
	} {
		t.Run(tc.path, func(t *testing.T) {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest("GET", tc.path, nil))
			if w.Code != tc.code || !strings.Contains(w.Body.String(), tc.contains) {
				t.Fatalf("status %d, body %q", w.Code, w.Body.String())
			}
			if tc.path == "/api/flows" && (w.Header().Get("X-Journal-Dropped") != "7" || strings.Contains(w.Body.String(), "synthetic-body")) {
				t.Fatal("flow list must expose losses and omit captured bodies")
			}
		})
	}
	for _, path := range []string{"/api/flows/flow1", "/", "/echo"} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("POST", path, strings.NewReader("change break point rules")))
		if w.Code < 400 {
			t.Fatalf("accepted mutation to %s", path)
		}
	}
	req := httptest.NewRequest("GET", "/echo", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "MDEyMzQ1Njc4OWFiY2RlZg==")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("control socket status %d", w.Code)
	}
}

func TestMaskedJournalAPI(t *testing.T) {
	store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	writer := journal.NewWriter(store, false)
	secret := "ada@lab.test"
	rec := journal.Record{ID: "safe", Revision: "v1", Status: "masked", OriginalRequest: journal.Body{Available: true, Text: secret}, SentRequest: journal.Body{Available: true, Text: "[dlp:login:SynLogin]@[dlp:domain:SynDom01]"}, Hits: []journal.Hit{{ID: "hit", RuleID: "email", Original: secret, Replacement: "[dlp:login:SynLogin]"}}}
	if !writer.TryRecord(rec) {
		t.Fatal("queue refused synthetic flow")
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(store, nil)
	for _, route := range []string{"/api/flows", "/api/flows/safe", "/api/rules", "/api/rules/email/hits"} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", route, nil))
		if w.Code != 200 || strings.Contains(w.Body.String(), secret) {
			t.Fatalf("%s: status %d, leaked=%t", route, w.Code, strings.Contains(w.Body.String(), secret))
		}
		if route == "/api/flows/safe" && !strings.Contains(w.Body.String(), "[dlp:login:SynLogin]") {
			t.Fatal("sanitized sent body missing")
		}
	}
}
