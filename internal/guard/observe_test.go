package guard

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lqqyt2423/go-mitmproxy/proxy"

	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/engine"
	"llm-guard/internal/config"
)

func TestObserveRulesRecordWithoutMasking(t *testing.T) {
	rules := fixtureRules(t)
	// A trial rule overlapping the enforced email rule, and one on its own.
	for _, rule := range []string{
		`{"id":"lab_mail","category":"PII","action":"observe","pattern":"[a-z]+@lab\\.test","layout":{"value":"$match","parts":[{"hide":{"capture":"$value","type":"email"}}]}}`,
		`{"id":"inventory","category":"PII","action":"observe","pattern":"INV-[0-9]{4}","layout":{"value":"$match","parts":[{"hide":{"capture":"$value","type":"asset_id"}}]}}`,
	} {
		if _, err := rules.SaveRule([]byte(rule), ""); err != nil {
			t.Fatal(err)
		}
	}
	store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	w := journal.NewWriter(store, true, true)
	audit := journaled(t, rules, w, true, true)
	f := flowFor("/v1/responses", `{"input":"ada@lab.test asks about INV-1234"}`)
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
	rec, err := store.Flow(journal.WithOriginals(context.Background()), f.Id.String())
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

func TestRuleScopeWithMaskCache(t *testing.T) {
	rec := &recorder{}
	a := newAddon(t, fixtureConfig(t, func(c *config.Config) {
		c.Cache = &config.CacheConfig{MaxBytes: 65536, MaxEntries: 20, TTL: time.Hour}
	}), fixtureRules(t), Services{Journal: rec, Capture: JournalCapture(true, true)})
	const definition = `
category: PII
pattern: INV-[0-9]+
examples: {match: [INV-42]}
layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}
`
	for _, rule := range []string{
		`id: inventory
action: enforce
scope: {endpoints: [openai-responses], paths: ['/input/1/content']}`,
		`id: inventory_trial
action: observe
scope: {endpoints: [compatible], paths: ['/input/0/content']}`,
	} {
		if _, err := rulesOf(t, a).SaveRule([]byte(rule+definition), ""); err != nil {
			t.Fatal(err)
		}
	}
	const body = `{"input":[{"content":"INV-42"},{"content":"INV-42"}]}`
	var primedCalls int64
	for i, host := range []string{"api.openai.com", "team.example", "api.openai.com", "team.example"} {
		f := flowFor("/v1/responses", body)
		f.Request.URL.Host = host
		a.Requestheaders(f)
		a.Request(f)
		if active := a.flow(f); active == nil || !active.forwarded {
			t.Fatal("request failed", host)
		}
		a.RequestError(f, nil)
		var masked, seen []engine.Finding
		for _, h := range rec.event(t, f).Findings {
			if h.Observed {
				seen = append(seen, h)
			} else {
				masked = append(masked, h)
			}
		}
		if host == "api.openai.com" {
			if len(masked) != 1 || masked[0].Path != "/input/1/content" || len(seen) != 0 ||
				string(f.Request.Body) != `{"input":[{"content":"INV-42"},{"content":"`+masked[0].Replacement+`"}]}` {
				t.Fatalf("%s: %s, %+v, %+v", host, f.Request.Body, masked, seen)
			}
		} else if len(masked) != 0 || len(seen) != 1 || seen[0].Path != "/input/0/content" || string(f.Request.Body) != body {
			t.Fatalf("%s: %s, %+v, %+v", host, f.Request.Body, masked, seen)
		}
		calls := a.RuleCosts().Calls
		t.Logf("request %d, host %s, detector calls %d", i+1, host, calls)
		if i == 1 {
			primedCalls = calls
			if primedCalls == 0 {
				t.Fatal("cold requests did not scan any fields")
			}
		} else if i > 1 && calls != primedCalls {
			t.Fatalf("repeated request missed field cache: primed %d, now %d", primedCalls, calls)
		}
	}
}
