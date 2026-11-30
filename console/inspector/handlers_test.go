package inspector

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/journal"
)

type fixtureStore struct {
	record journal.Record
}

func (fixtureStore) RequestSizeStats(context.Context) (journal.RequestSizeStats, error) {
	return journal.RequestSizeStats{}, nil
}
func (fixtureStore) Facets(context.Context) (journal.Facets, error) {
	return journal.Facets{Endpoints: []string{"synthetic"}, Statuses: []string{"masked"}}, nil
}
func (s fixtureStore) Flow(_ context.Context, id string) (journal.Record, error) {
	if id == s.record.ID {
		return s.record, nil
	}
	return journal.Record{}, sql.ErrNoRows
}
func (s fixtureStore) Flows(_ context.Context, q journal.FlowQuery) (journal.FlowPage, error) {
	if q.Cursor != "" {
		return journal.FlowPage{}, journal.ErrCursor
	}
	return journal.FlowPage{Items: []journal.Record{s.record}}, nil
}
func (s fixtureStore) Hits(_ context.Context, rule string, limit int, cursor string) (journal.HitPage, error) {
	if rule != "email" || cursor != "" {
		return journal.HitPage{}, nil
	}
	return journal.HitPage{Items: s.record.Hits}, nil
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
	store := fixtureStore{journal.Record{ID: "flow1", Path: "/v1/responses", Mode: "mask", MaskStyle: "enhanced",
		OriginalRequest: journal.Body{Text: `{"messages":[{"role":"user","content":"synthetic-body"}]}`, Available: true},
		Hits:            []journal.Hit{{ID: "hit2", FlowID: "flow1", RuleID: "email", Revision: "r1"}}}}
	handler := legacyHandler(store, func() Status { return Status{Dropped: 7, StoreOriginals: true} })
	for _, tc := range []struct {
		path     string
		code     int
		contains string
	}{
		{"/", 200, "<html"}, {"/app.js", 200, "import"},
		{"/api/v1/status", 200, `"dropped":7`},
		{"/api/v1/facets", 200, "synthetic"},
		{"/api/v1/flows", 200, "flow1"}, {"/api/v1/flows?cursor=x", 400, ""},
		{"/api/v1/flows?limit=0", 400, ""}, {"/api/v1/flows?limit=201", 400, ""},
		{"/api/v1/flows/flow1", 200, `"hit2"`}, {"/api/v1/flows/flow1", 200, `"mask_style":"enhanced"`}, {"/api/v1/flows/expired", 404, ""},
		{"/api/v1/flows/flow1/bodies/original_request", 200, "synthetic-body"},
		{"/api/v1/flows/flow1/bodies/other", 404, ""},
		{"/api/v1/flows/flow1/conversation/original_request", 200, `"total":1`},
		{"/api/v1/flows/flow1/conversation/original_request?before=2", 400, ""},
		{"/api/v1/flows/flow1/conversation/client_response", 404, ""},
		{"/api/v1/rules", 200, "hit2"}, {"/api/v1/rules/email/hits", 200, "flow1"},
		{"/api/v1/rules/other/hits", 200, `"items":[]`}, {"/api/v1/rules/email/versions/r1", 200, "revision: r1"},
		{"/api/v1/rules/email/versions/missing", 404, ""}, {"/missing", 404, ""},
		{"/api/flows", 404, ""}, {"/api/v1/unknown", 404, ""},
	} {
		t.Run(tc.path, func(t *testing.T) {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest("GET", tc.path, nil))
			if w.Code != tc.code || !strings.Contains(w.Body.String(), tc.contains) {
				t.Fatalf("status %d, body %q", w.Code, w.Body.String())
			}
			if (tc.path == "/api/v1/flows" || tc.path == "/api/v1/flows/flow1") && strings.Contains(w.Body.String(), "synthetic-body") {
				t.Fatal("listing and card metadata must not carry bodies")
			}
		})
	}
	for _, path := range []string{"/api/v1/flows/flow1", "/", "/echo"} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("POST", path, strings.NewReader("change break point rules")))
		if w.Code < 400 {
			t.Fatalf("accepted mutation to %s", path)
		}
	}
	req := httptest.NewRequest("GET", "/echo", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("control socket status %d", w.Code)
	}
}

func TestConversationPagesFromTheEnd(t *testing.T) {
	var msgs []string
	for i := range 23 {
		msgs = append(msgs, fmt.Sprintf(`{"role":"user","content":"m%d"}`, i))
	}
	body := `{"model":"x","messages":[` + strings.Join(msgs, ",") + `]}`
	store := fixtureStore{journal.Record{ID: "f", SentRequest: journal.Body{Text: body, Available: true}}}
	h := legacyHandler(store, nil)
	read := func(query string) conversationPage {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/flows/f/conversation/sent_request"+query, nil))
		var p conversationPage
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &p) != nil {
			t.Fatal(w.Code, w.Body.String())
		}
		return p
	}
	p := read("?limit=5")
	if p.Total != 23 || p.Start != 18 || len(p.Messages) != 5 || p.Messages[4].Parts[0].Text != "m22" || !p.Complete {
		t.Fatalf("%+v", p)
	}
	p = read("?limit=5&before=3")
	if p.Start != 0 || len(p.Messages) != 3 || p.Messages[0].Index != 0 {
		t.Fatalf("%+v", p)
	}
}

func TestMaskedJournalAPI(t *testing.T) {
	store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	writer := journal.NewWriter(store, false, true)
	secret := "ada@lab.test"
	rec := journal.Record{ID: "safe", Revision: "v1", Status: "masked", OriginalRequest: journal.Body{Available: true, Text: secret}, SentRequest: journal.Body{Available: true, Text: "[dlp:login:SynLogin]@[dlp:domain:SynDom01]"}, Hits: []journal.Hit{{ID: "hit", RuleID: "email", Original: secret, Replacement: "[dlp:login:SynLogin]"}}}
	if !writer.TryRecord(rec) {
		t.Fatal("queue refused synthetic flow")
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	handler := legacyHandler(store, nil)
	for _, route := range []string{"/api/v1/flows", "/api/v1/flows/safe", "/api/v1/flows/safe/bodies/original_request", "/api/v1/flows/safe/bodies/sent_request", "/api/v1/rules", "/api/v1/rules/email/hits"} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", route, nil))
		if w.Code != 200 || strings.Contains(w.Body.String(), secret) {
			t.Fatalf("%s: status %d, leaked=%t", route, w.Code, strings.Contains(w.Body.String(), secret))
		}
		if route == "/api/v1/flows/safe/bodies/sent_request" && !strings.Contains(w.Body.String(), "[dlp:login:SynLogin]") {
			t.Fatal("sanitized sent body missing")
		}
	}
}

func TestRequestSizesInPrivateJournalAPI(t *testing.T) {
	store, err := journal.Open(filepath.Join(t.TempDir(), "db"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	size, elapsed, count := int64(2<<20), int64(time.Millisecond), int64(10)
	now := time.Now()
	for i, row := range []journal.Record{
		{ID: "measured", RequestBodyBytes: &size, RequestProcessingNS: &elapsed, RequestFindings: &count, OriginalRequest: journal.LimitedBody("private")},
		{ID: "missing"},
	} {
		row.Finished = now.Add(-time.Duration(i) * time.Second)
		if err := store.Put(context.Background(), row); err != nil {
			t.Fatal(err)
		}
	}
	handler := legacyHandler(PrivateView{Reader: store}, nil)
	read := func(url string, target any) {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", url, nil))
		if w.Code != 200 || strings.Contains(w.Body.String(), "private") {
			t.Fatalf("%s: %d %s", url, w.Code, w.Body.String())
		}
		if err := json.Unmarshal(w.Body.Bytes(), target); err != nil {
			t.Fatal(err)
		}
	}
	var stats journal.RequestSizeStats
	read("/api/v1/stats", &stats)
	if stats.Requests != 2 || stats.Measured != 1 || stats.TotalBytes != size || stats.MaxBytes == nil || *stats.MaxBytes != size ||
		stats.TimedRequests != 1 || stats.TotalProcessingNS != elapsed || stats.MaxProcessingNS == nil || *stats.MaxProcessingNS != elapsed ||
		stats.ScannedRequests != 1 || stats.TotalFindings != count {
		t.Fatal(stats)
	}
	var listed page[flowSummary]
	read("/api/v1/flows?limit=1", &listed)
	if len(listed.Items) != 1 || listed.Next == "" || listed.Items[0].ID != "measured" {
		t.Fatal(listed)
	}
	r := listed.Items[0]
	if r.RequestBodyBytes == nil || *r.RequestBodyBytes != size || r.RequestProcessingNS == nil || *r.RequestProcessingNS != elapsed || r.RequestFindings == nil || *r.RequestFindings != count {
		t.Fatal(r)
	}
	next := listed.Next
	listed = page[flowSummary]{}
	read("/api/v1/flows?limit=1&cursor="+next, &listed)
	if len(listed.Items) != 1 || listed.Next != "" || listed.Items[0].ID != "missing" {
		t.Fatal(listed)
	}
}
