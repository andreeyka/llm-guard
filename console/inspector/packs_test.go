package inspector

import (
	"encoding/json"
	"github.com/andreeyka/llm-guard/console/evaluation/evaluationtest"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine/catalog"
	"github.com/andreeyka/llm-guard/engine/domain"
)

type packRecorder struct {
	RuleControl
	source, digest string
	rollback       bool
	audit          rulesmgr.Audit
	writes         int
	err            error
}

func (p *packRecorder) ChangePack(source string, rollback bool, digest string, audit rulesmgr.Audit) error {
	p.source, p.rollback, p.digest, p.audit = source, rollback, digest, audit
	p.writes++
	return p.err
}

func TestPackChangesRequireWriteAndAudit(t *testing.T) {
	p := &packRecorder{}
	body := `{"source":"team","digest":"reviewed","reason":" проверить "}`
	for _, verb := range []string{"apply", "rollback"} {
		path := "/api/v1/rule-packs/" + verb
		read := legacyHandler(fixtureStore{}, nil)
		if w := promotionRequest(read, "POST", path, body); w.Code < 400 {
			t.Fatal("read-only console accepted", verb)
		}
		h := legacyHandler(fixtureStore{}, nil, WithRuleControl(p))
		count := p.writes
		for _, headers := range [][]string{{"Sec-Fetch-Site", "cross-site"}, {"Content-Type", "text/plain"}, {"X-LLM-Guard-Actor-Encoding", "bad"}} {
			if w := promotionRequest(h, "POST", path, body, headers...); w.Code < 400 || p.writes != count {
				t.Fatal("invalid write accepted", verb, headers, w.Code)
			}
		}
		if w := promotionRequest(h, "POST", path, `{"source":"team"}`); w.Code != 400 || p.writes != count {
			t.Fatal("missing digest accepted", w.Code)
		}
		w := promotionRequest(h, "POST", path, body, "X-LLM-Guard-Actor", "operator")
		if w.Code != http.StatusOK || p.writes != count+1 || p.rollback != (verb == "rollback") ||
			p.source != "team" || p.digest != "reviewed" || p.audit.Actor != "operator" || p.audit.Reason != "проверить" || p.audit.Remote == "" {
			t.Fatalf("%d %s: %+v", w.Code, w.Body, p)
		}
		p.err = rulesmgr.ErrPackPreview
		if w := promotionRequest(h, "POST", path, body); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "preview_changed") {
			t.Fatalf("stale preview: %d %s", w.Code, w.Body)
		}
		p.err = nil
	}
}

func TestPackPreviewEffectiveRulesAndJournal(t *testing.T) {
	eval := WithEvaluation(evaluationtest.Service(t))
	snapshot := func(file string) *rulesmgr.Snapshot {
		t.Helper()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "layer.yaml"), []byte("version: 2\nrules:\n"+file), 0600); err != nil {
			t.Fatal(err)
		}
		m, err := rulesmgr.New(dir, false)
		if err != nil {
			t.Fatal(err)
		}
		return m.Snapshot()
	}
	old := snapshot("  - " + inventoryRule + "\n")
	rule := strings.NewReplacer(`"id":"inventory"`, `"id":"stock"`, `"action":"enforce"`, `"action":"observe"`).Replace(inventoryRule)
	next := snapshot("  - " + rule + "\n  - {id: email, override: true, action: disabled}\n")
	f := WithPackPreview(func(source string, rollback bool) (*rulesmgr.Snapshot, *rulesmgr.Snapshot, string, error) {
		if source != "team" || !rollback {
			t.Fatal(source, rollback)
		}
		return old, next, "reviewed", nil
	})
	store := fixtureStore{journal.Record{ID: "flow1", Format: "openai-chat", OriginalRequest: journal.Body{Available: true, Text: `{"messages":[{"content":"INV-12345"}]}`}}}
	for _, tc := range []struct {
		name    string
		reader  Reader
		replay  bool
		options []Option
	}{
		{"originals", store, true, nil},
		{"private", PrivateView{store}, false, nil},
		{"metadata", MetadataView{store}, false, nil},
		{"analytics", store, false, []Option{WithAnalytics(nil, false, true)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := legacyHandler(tc.reader, nil, append(tc.options, f, eval)...)
			w := promotionRequest(h, "POST", "/api/v1/rule-packs/preview", `{"source":"team","rollback":true,"flows":1}`)
			var got packPreview
			if w.Code != 200 || strings.Contains(w.Body.String(), "INV-12345") {
				t.Fatal(w.Code, w.Body.String())
			}
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got.Digest != "reviewed" || len(got.Changes) != 3 || got.Replay.Available != tc.replay {
				t.Fatal(got)
			}
			email, inventory, stock := got.Changes[0], got.Changes[1], got.Changes[2]
			if email.Rule != "email" || email.Change != "changed" || !slices.Equal(email.Fields, []string{"action"}) ||
				email.BeforeAction != "enforce" || email.AfterAction != "disabled" ||
				inventory.Rule != "inventory" || inventory.Change != "removed" || stock.Rule != "stock" || stock.Change != "added" {
				t.Fatal(got.Changes)
			}
			if tc.replay {
				if len(got.Replay.Rules) != 2 || got.Replay.Rules[0].Rule != "inventory" || got.Replay.Rules[0].Before != 1 ||
					got.Replay.Rules[1].Rule != "stock" || got.Replay.Rules[1].ObservedAfter != 1 || got.Replay.Rules[1].After != 0 {
					t.Fatal(got.Replay)
				}
			} else if len(got.Replay.Rules) != 0 {
				t.Fatal(got.Replay)
			}
		})
	}
}

// Replay reads tool arguments as the proxy does: field rules by member name and
// structure rules over numbers, with the same exceptions, whatever the style.
func TestReplayToolArgumentFields(t *testing.T) {
	eval := WithEvaluation(evaluationtest.Service(t))
	manager, err := rulesmgr.New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	before := manager.Snapshot()
	if err := manager.SetActionsFor([]domain.RuleID{"coordinates_point", "coordinates_bbox", "city_field"}, domain.Observe, 0, rulesmgr.Audit{}); err != nil {
		t.Fatal(err)
	}
	if err := manager.AddException(catalog.Exception{Value: "55.755, 37.617", Rules: []domain.RuleID{"coordinates_point"}}, rulesmgr.Audit{}); err != nil {
		t.Fatal(err)
	}
	after := manager.Snapshot()
	preview := WithPackPreview(func(string, bool) (*rulesmgr.Snapshot, *rulesmgr.Snapshot, string, error) {
		return before, after, "geo", nil
	})
	const args = `{"city":"New Castle","type":"Point","coordinates":[37.617,55.755,110],"bbox":[37,55,100,38,56,200]}`
	store := fixtureStore{journal.Record{ID: "flow1", Format: "openai-responses", OriginalRequest: journal.Body{Available: true,
		Text: `{"input":[{"type":"function_call","arguments":` + mustJSON(args) + `}]}`}}}
	for _, tc := range []struct {
		reader    Reader
		available bool
		want      map[domain.RuleID]packHitDelta
	}{
		{store, true, map[domain.RuleID]packHitDelta{
			"coordinates_point": {Rule: "coordinates_point", Before: 1},
			"coordinates_bbox":  {Rule: "coordinates_bbox", Before: 1, ObservedAfter: 1},
			"city_field":        {Rule: "city_field", Before: 1, ObservedAfter: 1},
		}},
		{PrivateView{store}, false, map[domain.RuleID]packHitDelta{}},
	} {
		h := legacyHandler(tc.reader, nil, preview, eval)
		w := promotionRequest(h, "POST", "/api/v1/rule-packs/preview", `{"source":"team"}`)
		var got packPreview
		if err := json.Unmarshal(w.Body.Bytes(), &got); w.Code != 200 || err != nil || got.Replay.Available != tc.available || got.Replay.Partial ||
			strings.Contains(w.Body.String(), "New Castle") || strings.Contains(w.Body.String(), "37.617") {
			t.Fatalf("%d %s %v", w.Code, w.Body, err)
		}
		counts := map[domain.RuleID]packHitDelta{}
		for _, delta := range got.Replay.Rules {
			counts[delta.Rule] = delta
		}
		if !reflect.DeepEqual(counts, tc.want) {
			t.Fatalf("got %+v\nwant %+v", counts, tc.want)
		}
	}
	// A draft that re-enforces the bbox shows the structure at its own path,
	// inside the arguments string.
	source := before.RuleYAML["coordinates_bbox"] + "\nscope: {paths: ['/input/0/arguments/bbox']}\n"
	request := `{"source":` + mustJSON(source) + `,"replaces":"coordinates_bbox"}`
	h := legacyHandler(store, nil, WithRuleControl(manager), eval)
	w := promotionRequest(h, "POST", "/api/v1/rule-drafts/backtest", request)
	var draft backtestResponse
	if err := json.Unmarshal(w.Body.Bytes(), &draft); w.Code != 200 || err != nil || draft.Partial || draft.Rule.Before != 0 || draft.Rule.After != 1 || len(draft.Added) != 1 {
		t.Fatalf("draft: %d %s %v", w.Code, w.Body, err)
	}
	if added := draft.Added[0]; added.Text != "55, 37; 56, 38" || added.Path != "/input/0/arguments/bbox" || added.Flow != "flow1" {
		t.Fatal(added)
	}
}
