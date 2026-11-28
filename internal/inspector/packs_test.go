package inspector

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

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
