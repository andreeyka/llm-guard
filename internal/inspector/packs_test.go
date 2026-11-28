package inspector

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"llm-guard/internal/catalog"
	"llm-guard/internal/domain"
	"llm-guard/internal/journal"
	"llm-guard/internal/rulesmgr"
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
		read := NewHandler(fixtureStore{}, nil)
		if w := promotionRequest(read, "POST", path, body); w.Code < 400 {
			t.Fatal("read-only console accepted", verb)
		}
		h := NewHandler(fixtureStore{}, nil, WithRuleControl(p))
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
			h := NewHandler(tc.reader, nil, append(tc.options, f)...)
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

func TestEnhancedReplayToolArguments(t *testing.T) {
	manager, err := rulesmgr.New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	before := manager.Snapshot()
	if err := manager.SetActionsFor([]domain.RuleID{"coordinates_decimal", "city_label"}, domain.Observe, 0, rulesmgr.Audit{}); err != nil {
		t.Fatal(err)
	}
	if err := manager.AddException(catalog.Exception{Value: "55.755", Rules: []domain.RuleID{"coordinates_decimal"}}, rulesmgr.Audit{}); err != nil {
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
		style                                     string
		reader                                    Reader
		available                                 bool
		coordinateBefore, coordinateObserve, city int
	}{
		{"enhanced", store, true, 6, 4, 1},
		{"classic", store, true, 0, 0, 0},
		{"enhanced", PrivateView{store}, false, 0, 0, 0},
	} {
		h := NewHandler(tc.reader, nil, WithMaskStyle(tc.style), preview)
		w := promotionRequest(h, "POST", "/api/v1/rule-packs/preview", `{"source":"team"}`)
		var got packPreview
		if err := json.Unmarshal(w.Body.Bytes(), &got); w.Code != 200 || err != nil || got.Replay.Available != tc.available || got.Replay.Partial ||
			strings.Contains(w.Body.String(), "New Castle") || strings.Contains(w.Body.String(), "37.617") {
			t.Fatalf("%s: %d %s %v", tc.style, w.Code, w.Body, err)
		}
		counts := map[domain.RuleID]packHitDelta{}
		for _, delta := range got.Replay.Rules {
			counts[delta.Rule] = delta
		}
		coordinates, city := counts["coordinates_decimal"], counts["city_label"]
		if coordinates.Before != tc.coordinateBefore || coordinates.After != 0 || coordinates.ObservedAfter != tc.coordinateObserve ||
			city.Before != tc.city || city.After != 0 || city.ObservedAfter != tc.city {
			t.Fatalf("%s: %+v", tc.style, counts)
		}
	}
	// A draft that re-enforces just the bbox must show the four affected
	// number fields at their actual paths, including inside an arguments string.
	source := before.RuleYAML["coordinates_decimal"] + "\nscope: {paths: ['/input/0/arguments/bbox/*']}\n"
	request := `{"source":` + mustJSON(source) + `,"replaces":"coordinates_decimal"}`
	h := NewHandler(store, nil, WithMaskStyle("enhanced"), WithRuleControl(manager))
	w := promotionRequest(h, "POST", "/api/v1/rule-drafts/backtest", request)
	var draft backtestResponse
	if err := json.Unmarshal(w.Body.Bytes(), &draft); w.Code != 200 || err != nil || draft.Partial || draft.Rule.Before != 0 || draft.Rule.After != 4 || len(draft.Added) != 4 {
		t.Fatalf("draft: %d %s %v", w.Code, w.Body, err)
	}
	last := draft.Added[3]
	if last.Text != "56" || last.Path != "/input/0/arguments/bbox/4" || last.Flow != "flow1" {
		t.Fatal(last)
	}

}
