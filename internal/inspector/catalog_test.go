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
	h := NewHandler(PrivateView{fixtureStore{record: r}}, nil)
	for _, route := range []string{"/api/flows/old", "/api/flows", "/api/rules/email/hits"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", route, nil))
		if w.Code != 200 || strings.Contains(w.Body.String(), raw) {
			t.Fatal(route, w.Code, w.Body.String())
		}
	}
}
