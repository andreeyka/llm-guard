package inspector

import (
	"context"
	"llm-guard/internal/journal"
	"llm-guard/internal/rulesmgr"
	"net/http/httptest"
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
