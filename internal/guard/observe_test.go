package guard

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lqqyt2423/go-mitmproxy/proxy"

	"llm-guard/internal/journal"
)

func TestObserveRulesRecordWithoutMasking(t *testing.T) {
	a, _ := fixtureAddon(t)
	// A trial rule overlapping the enforced email rule, and one on its own.
	for _, rule := range []string{
		`{"id":"lab_mail","category":"PII","action":"observe","pattern":"[a-z]+@lab\\.test","layout":{"value":"$match","parts":[{"hide":{"capture":"$value","type":"email"}}]}}`,
		`{"id":"inventory","category":"PII","action":"observe","pattern":"INV-[0-9]{4}","layout":{"value":"$match","parts":[{"hide":{"capture":"$value","type":"asset_id"}}]}}`,
	} {
		if _, err := a.rules.SaveRule([]byte(rule), ""); err != nil {
			t.Fatal(err)
		}
	}
	store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	w := journal.NewWriter(store, true, true)
	audit := WithJournal(a, w, true, true)
	f := flowFor("/v1/responses", `{"input":"ada@lab.test asks about INV-1234"}`)
	f.Id = uuid.New()
	audit.Requestheaders(f)
	audit.Request(f)
	sent := string(f.Request.Body)
	if strings.Contains(sent, "ada@lab.test") || !strings.Contains(sent, "INV-1234") {
		t.Fatalf("observe rule changed the request or email went out: %s", sent)
	}
	f.Response = &proxy.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: []byte("{}")}
	audit.Responseheaders(f)
	audit.Response(f)
	audit.FlowFinished(f, int64(len(f.Response.Body)), true)
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	rec, err := store.Flow(context.Background(), f.Id.String())
	if err != nil {
		t.Fatal(err)
	}
	if rec.ObservedFindings == nil || *rec.ObservedFindings != 2 || rec.ObserveSkipped || *rec.RequestFindings != 2 {
		t.Fatalf("counts %+v %+v", rec.ObservedFindings, rec.RequestFindings)
	}
	observed := map[string]journal.Hit{}
	for _, h := range rec.Hits {
		if h.Observed {
			observed[h.RuleID] = h
		}
	}
	inv, mail := observed["inventory"], observed["lab_mail"]
	if inv.Replacement != "" || inv.CoveredBy != "" || inv.Original != "INV-1234" || !strings.HasPrefix(inv.ID, "o") {
		t.Fatalf("inventory %+v", inv)
	}
	if !strings.HasPrefix(mail.CoveredBy, "email") {
		t.Fatalf("lab_mail %+v", mail)
	}
	if got := rec.OriginalRequest.Text[inv.Start:inv.End]; !strings.Contains(got, "INV-1234") {
		t.Fatalf("observed span %q", got)
	}
}
