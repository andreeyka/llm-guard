package inspector

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine/domain"
)

type promotionRecorder struct {
	RuleControl
	target  string
	ids     []domain.RuleID
	audit   rulesmgr.Audit
	preview string
	writes  int
}

func (p *promotionRecorder) PromotionPatch(target string, ids []domain.RuleID) (rulesmgr.PromotionPreview, error) {
	p.target, p.ids = target, ids
	return rulesmgr.PromotionPreview{Patch: "--- /dev/null\n+++ b/rules.d/project.yaml\n", ETag: `"reviewed"`}, nil
}

func (p *promotionRecorder) Promote(target string, ids []domain.RuleID, audit rulesmgr.Audit, preview ...string) error {
	p.target, p.ids, p.audit = target, ids, audit
	if len(preview) > 0 {
		p.preview = preview[0]
	}
	p.writes++
	return nil
}

func promotionRequest(h http.Handler, method, path, body string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestPromotionCapabilities(t *testing.T) {
	const path = "/api/v1/rule-promote"
	for _, tc := range []struct {
		name             string
		control, promote bool
	}{
		{"read", false, false}, {"export", true, false}, {"write", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			control := &promotionRecorder{}
			opts := []Option{WithRulePromotion(tc.promote)}
			if tc.control {
				opts = append(opts, WithRuleControl(control))
			}
			h := legacyHandler(fixtureStore{}, nil, opts...)
			w := promotionRequest(h, "GET", "/api/v1/status", "")
			var status Status
			if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil || status.RuleControl != tc.control || status.RulePromote != tc.promote {
				t.Fatalf("status %s: %v", w.Body, err)
			}
			w = promotionRequest(h, "GET", path+"?target=project.yaml&id=email&id=phone", "")
			if tc.control {
				if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") || !strings.HasPrefix(w.Body.String(), "--- ") ||
					control.target != "project.yaml" || !slices.Equal(control.ids, []domain.RuleID{"email", "phone"}) {
					t.Fatalf("preview %d %s: %+v", w.Code, w.Body, control)
				}
			} else if w.Code != 404 || control.target != "" {
				t.Fatalf("read-mode preview %d: %s", w.Code, w.Body)
			}
			w = promotionRequest(h, "POST", path, `{"target":"project.yaml","reason":" review "}`, "X-LLM-Guard-Actor", "%D0%90", "X-LLM-Guard-Actor-Encoding", "percent")
			if tc.promote {
				if w.Code != 200 || control.writes != 1 || control.ids != nil || control.audit.Actor != "А" || control.audit.Reason != "review" || control.audit.Remote == "" {
					t.Fatalf("promote %d: %+v", w.Code, control)
				}
			} else if w.Code < 400 || control.writes != 0 {
				t.Fatalf("disabled write %d: %+v", w.Code, control)
			}
		})
	}
}

func TestPromotionSelectionAndWriteGuards(t *testing.T) {
	const path = "/api/v1/rule-promote"
	control := &promotionRecorder{}
	h := legacyHandler(fixtureStore{}, nil, WithRuleControl(control))
	if w := promotionRequest(h, "GET", path+"?target=project.yaml", ""); w.Code != 200 || control.ids != nil {
		t.Fatalf("preview all %d: %+v", w.Code, control)
	}
	for _, tc := range []struct {
		body    string
		headers []string
		code    int
	}{
		{`{"target":"project.yaml","ids":[]}`, nil, 400},
		{`{"target":"project.yaml","ids":null}`, nil, 400},
		{`{"target":"project.yaml","ids":[""]}`, nil, 400},
		{`{"target":"project.yaml","id":["a"]}`, nil, 400},
		{`{"target":"project.yaml"}`, []string{"Sec-Fetch-Site", "cross-site"}, 403},
		{`{"target":"project.yaml"}`, []string{"Content-Type", "text/plain"}, 415},
		{`{"target":"project.yaml"}`, []string{"X-LLM-Guard-Actor", strings.Repeat("a", 65)}, 400},
	} {
		if w := promotionRequest(h, "POST", path, tc.body, tc.headers...); w.Code != tc.code || control.writes != 0 {
			t.Fatalf("POST %s %v: %d %s", tc.body, tc.headers, w.Code, w.Body)
		}
	}
	w := promotionRequest(h, "POST", path, `{"target":"local.yaml","ids":["phone"],"preview":"opaque"}`)
	if w.Code != 200 || control.target != "local.yaml" || !slices.Equal(control.ids, []domain.RuleID{"phone"}) || control.writes != 1 || control.preview != "opaque" {
		t.Fatalf("promote selection %d: %+v", w.Code, control)
	}
}

func TestPromotionConflictNamesFilesAndRule(t *testing.T) {
	dir := t.TempDir()
	for name, action := range map[string]string{"team.yaml": "disabled", rulesmgr.RulesFile: "observe"} {
		raw := "version: 2\nrules:\n  - {id: email, override: true, action: " + action + "}\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	manager, err := rulesmgr.New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	h := legacyHandler(fixtureStore{}, nil, WithRuleControl(manager))
	const path = "/api/v1/rule-promote"
	for _, w := range []*httptest.ResponseRecorder{
		promotionRequest(h, "GET", path+"?target=early.yaml", ""),
		promotionRequest(h, "POST", path, `{"target":"early.yaml"}`),
	} {
		var out struct{ Error ruleProblem }
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 409 || out.Error.Kind != "promotion_conflict" {
			t.Fatalf("conflict %d %s: %v", w.Code, w.Body, err)
		}
		for _, detail := range []string{"early.yaml", "team.yaml", "email"} {
			if !strings.Contains(out.Error.Message, detail) {
				t.Errorf("missing %s in %s", detail, out.Error.Message)
			}
		}
	}
	w := promotionRequest(h, "GET", path+"?target=team.yaml", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "+++ b/rules.d/team.yaml") || !strings.Contains(w.Body.String(), "action: observe") {
		t.Fatalf("preview %d %s", w.Code, w.Body)
	}
	token := w.Header().Get("ETag")
	if token == "" {
		t.Fatalf("invalid ETag %q", token)
	}
	if err := manager.SetAction("phone_international", domain.Observe); err != nil {
		t.Fatal(err)
	}
	request := func(token string) *httptest.ResponseRecorder {
		return promotionRequest(h, "POST", path, `{"target":"team.yaml","preview":`+mustJSON(token)+`}`)
	}
	w = request(token)
	if w.Code != 409 || !strings.Contains(w.Body.String(), `"kind":"preview_changed"`) || manager.Snapshot().Sources["email"].File != rulesmgr.RulesFile {
		t.Fatalf("stale preview %d %s", w.Code, w.Body)
	}
	w = promotionRequest(h, "GET", path+"?target=team.yaml", "")
	if w.Code != 200 || w.Header().Get("ETag") == token || !strings.Contains(w.Body.String(), "phone_international") {
		t.Fatalf("refreshed preview %d %s", w.Code, w.Body)
	}
	w = request(w.Header().Get("ETag"))
	if w.Code != 200 || manager.Snapshot().Sources["email"].File != "team.yaml" {
		t.Fatalf("promotion %d %s", w.Code, w.Body)
	}
}
