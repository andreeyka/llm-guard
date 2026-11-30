package inspector

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine/catalog"
)

func TestSnippetUsesVerifiedNestedFieldAndWireCoordinates(t *testing.T) {
	m, err := rulesmgr.New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	// The selected local part is repeated in a different address. Its "a"
	// has an escaped spelling inside JSON encoded as a tool argument string.
	const input = `{"type":"function_call","arguments":"{\"user\":\"Почта ada@other.test и \\u0061da@lab.test рядом\"}"}`
	body := `{"input":[` + input + `],"instructions":"unrelated secret"}`
	field := "Почта ada@other.test и ada@lab.test рядом"
	raw := strings.Index(body, `\\u0061da`)
	decoded := strings.LastIndex(field, "ada")
	fp := store.Fingerprint("ada")
	hit := journal.Hit{ID: "o1", RuleID: "email", Revision: m.Snapshot().Revision, Value: fp, Original: "ada", Path: "/input/0/arguments/user",
		Direction: "request", Observed: true, Start: raw, End: raw + len(`\\u0061da`), DecodedStart: decoded, DecodedEnd: decoded + 3}
	rec := journal.Record{ID: "one", Format: "openai-responses", OriginalRequest: journal.Body{Available: true, Text: body}, Hits: []journal.Hit{hit}}
	const path = "/api/v1/flows/one/hits/o1/snippet"
	check := func(reader Reader, originals, bodies bool, code int, want string) {
		t.Helper()
		h := NewHandler(reader, nil, WithAnalytics(store, originals, bodies), WithRuleControl(m))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != code || strings.Contains(w.Body.String(), "other.test") || strings.Contains(w.Body.String(), "unrelated secret") {
			t.Fatalf("unexpected snippet response: %d", w.Code)
		}
		var v struct {
			Text, Rule, Value string
			Error             *ruleProblem
		}
		if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil || v.Text != want {
			t.Fatal("incorrect snippet")
		}
		if code == 200 && (v.Rule != "email" || v.Value != fp) || code != 200 && (v.Error == nil || v.Error.Message == "") {
			t.Fatal("missing identity or diagnostic")
		}
	}
	check(fixtureStore{rec}, true, true, 200, "ada@lab.test")
	// A missing historical version still permits a small verified field fragment.
	rec.Hits[0].Revision = "old"
	check(fixtureStore{rec}, true, true, 200, "ada@lab.test")
	rec.Hits[0].Revision = hit.Revision
	rec.Hits[0].DecodedStart, rec.Hits[0].DecodedEnd = 0, 0
	check(fixtureStore{rec}, true, true, 200, "ada@lab.test")
	rec.Hits[0].Start--
	check(fixtureStore{rec}, true, true, 404, "")
	rec.Hits[0] = hit
	check(PrivateView{fixtureStore{rec}}, true, true, 404, "")
	check(MetadataView{fixtureStore{rec}}, true, true, 404, "")
	check(fixtureStore{rec}, false, true, 404, "")
	check(fixtureStore{rec}, true, false, 404, "")
	rec.OriginalsOmitted = true
	check(fixtureStore{rec}, true, true, 404, "")
	rec.OriginalsOmitted = false
	rec.OriginalRequest.Truncated = true
	check(fixtureStore{rec}, true, true, 404, "")
	rec.OriginalRequest.Truncated = false
	rec.BodiesOmitted = true
	check(fixtureStore{rec}, true, true, 404, "")
	rec.BodiesOmitted = false
	rec.Hits[0].Direction = "response"
	check(fixtureStore{rec}, true, true, 404, "")

	// A new whole-value layout cannot turn a historical compound part into
	// a standalone example. Reconstruct the email using the recorded version.
	rec.Hits[0] = hit
	rec.Revision = m.Snapshot().Revision
	rec.RuleYAML = map[string]string{"email": m.Snapshot().RuleYAML["email"]}
	if err := store.Put(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SaveRule([]byte(strings.Replace(inventoryRule, "inventory", "email", 1)), "email"); err != nil {
		t.Fatal(err)
	}
	check(store, true, true, 200, "ada@lab.test")

	// A whole-value capture from the new version needs no neighbouring text.
	rec.Hits[0] = journal.Hit{ID: hit.ID, RuleID: "email", Direction: "request", Value: fp, Revision: m.Snapshot().Revision, Original: "INV-12345"}
	rec.OriginalRequest = journal.Body{}
	check(fixtureStore{rec}, true, true, 200, "INV-12345")
	check(PrivateView{fixtureStore{rec}}, true, true, 404, "")
	check(MetadataView{fixtureStore{rec}}, true, true, 404, "")
	check(fixtureStore{rec}, true, false, 404, "")
}

func TestVersionedExampleSaveAndConflict(t *testing.T) {
	do, m := editorHandler(t, journal.Record{})
	if code, _ := do("PUT", "/api/v1/rules/inventory", map[string]any{"source": inventoryRule, "create": true}); code != 200 {
		t.Fatal(code)
	}
	version := m.Snapshot().Versions["inventory"]
	var last rulesmgr.Change
	m.OnChange(func(change rulesmgr.Change) { last = change })
	write := func(examples map[string][]string, v string) (int, *ruleProblem) {
		t.Helper()
		var model map[string]any
		if err := json.Unmarshal([]byte(inventoryRule), &model); err != nil {
			t.Fatal(err)
		}
		model["examples"] = examples
		source, _ := json.Marshal(model)
		code, reply := do("PUT", "/api/v1/rules/inventory", map[string]any{"source": string(source), "reason": "Разметка журнала", "version": v}, "X-LLM-Guard-Actor", "Ada")
		if reply["error"] == nil {
			return code, nil
		}
		b, _ := json.Marshal(reply["error"])
		var p ruleProblem
		_ = json.Unmarshal(b, &p)
		return code, &p
	}
	good := map[string][]string{"match": {"INV-12345"}, "skip": {"clean"}}
	if code, p := write(good, version); code != 200 || p != nil {
		t.Fatal(code, p)
	}
	if last.Actor != "Ada" || last.Reason != "Разметка журнала" {
		t.Fatal("versioned save lost audit metadata")
	}
	rule, _ := m.Snapshot().Rule("inventory")
	if rule.Examples == nil || rule.Examples.Match[0] != "INV-12345" || rule.Examples.Skip[0] != "clean" {
		t.Fatal("examples were not retained")
	}
	if code, p := write(good, version); code != 409 || p.Kind != "rule_changed" {
		t.Fatal(code, p)
	}
	version = m.Snapshot().Versions["inventory"]
	bad := map[string][]string{"skip": {"INV-12345"}}
	if code, p := write(bad, version); code != 422 || p.Field != "examples.skip[0]" || !strings.Contains(p.Message, "исключение") || strings.Contains(p.Message, "INV-") {
		t.Fatal(code, p)
	}
	if code, p := write(map[string][]string{"match": {"clean"}}, version); code != 422 || p.Field != "examples.match[0]" || !strings.Contains(p.Message, "Проверьте") {
		t.Fatal(code, p)
	}
	if code, p := write(map[string][]string{"skip": make([]string, 51)}, version); code != 422 || p.Field != "examples" || !strings.Contains(p.Message, "50") {
		t.Fatal(code, p)
	}
	if code, p := write(map[string][]string{"skip": {strings.Repeat("я", 2049)}}, version); code != 422 || !strings.Contains(p.Message, "4096") {
		t.Fatal(code, p)
	}
	if m.Snapshot().Versions["inventory"] != version {
		t.Fatal("a rejected proposal mutated the catalog")
	}
	if err := m.AddException(catalog.Exception{Value: "INV-12345"}, rulesmgr.Audit{}); err == nil {
		t.Fatal("exception invalidated an existing match example")
	}
	// A different marked false positive becomes a valid skip after the
	// reviewed exception is applied. No rule edit silently creates one.
	if err := m.AddException(catalog.Exception{Value: "INV-67890"}, rulesmgr.Audit{}); err != nil {
		t.Fatal(err)
	}
	good["skip"] = append(good["skip"], "INV-67890")
	if code, p := write(good, m.Snapshot().Versions["inventory"]); code != 200 || p != nil {
		t.Fatal(code, p)
	}
	// Saving the supported maximum must also fit the outer JSON envelope.
	samples := make([]string, 50)
	for i := range samples {
		samples[i] = strings.Repeat("\n", 4094) + string(rune('A'+i))
	}
	if code, p := write(map[string][]string{"skip": samples}, m.Snapshot().Versions["inventory"]); code != 200 || p != nil {
		t.Fatal(code, p)
	}
	reloaded, err := rulesmgr.New(m.Dir(), false)
	if err != nil {
		t.Fatal(err)
	}
	saved, _ := reloaded.Snapshot().Rule("inventory")
	if saved.Examples == nil || !slices.Equal(saved.Examples.Skip, samples) {
		t.Fatal("multiline examples changed after a reload")
	}
}

func TestMarkedValuesBeyondTopViaAPI(t *testing.T) {
	m, err := rulesmgr.New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	db, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	v1, v2 := db.Fingerprint("frequent"), db.Fingerprint("rare")
	hits := []journal.Hit{
		{ID: "q1", Direction: "request", RuleID: "email", Value: v1}, {ID: "q2", Direction: "request", RuleID: "email", Value: v1},
		{ID: "q3", Direction: "request", RuleID: "email", Value: v2},
	}
	if err := db.Put(ctx, journal.Record{ID: "current", Hits: hits}); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{v2, db.Fingerprint("expired")} {
		if err := db.SetVerdict(ctx, journal.Verdict{Rule: "email", Value: key, Verdict: journal.VerdictConfirmed, FlowID: "expired", HitID: "q8"}); err != nil {
			t.Fatal(err)
		}
	}
	a, err := db.RuleAnalytics(ctx, "email", 1)
	if err != nil || len(a.Top) != 1 || a.Top[0].Value != v1 {
		t.Fatal("unexpected visible top")
	}
	h := NewHandler(db, nil, WithAnalytics(db, true, true), WithRuleControl(m))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/rules/email/verdicts", nil))
	var rows []journal.Verdict
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil || w.Code != 200 || len(rows) != 2 {
		t.Fatal("marked values missing")
	}
	for _, row := range rows {
		if row.Value == v2 && (row.FlowID != "current" || row.HitID != "q3") || row.Value != v2 && (row.FlowID != "" || row.HitID != "") {
			t.Fatal("incorrect retained reference")
		}
	}
}

func TestCompoundSnippetAddsRequiredContextAndExcludesAdjacentSecret(t *testing.T) {
	m, err := rulesmgr.New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	rule, _ := m.Snapshot().Rule("email")
	rule.Keywords = []catalog.Keyword{{Value: "mailbox", Boundary: catalog.KeywordBoth}}
	field := "private-value mailbox ada@lab.test"
	start := strings.Index(field, "ada")
	hit := journal.Hit{ID: "q2", RuleID: "email", Direction: "request", Path: "/input", Original: "ada", DecodedStart: start, DecodedEnd: start + 3}
	hits := []journal.Hit{
		{ID: "q1", RuleID: "other", Direction: "request", Path: "/input", DecodedStart: 0, DecodedEnd: len("private-value")},
		hit, {ID: "q3", RuleID: "email", Direction: "request", Path: "/input", DecodedStart: start + 4, DecodedEnd: len(field)},
	}
	if got := compoundExample(context.Background(), field, hit, hits, rule); !strings.Contains(got, "mailbox") || !strings.Contains(got, "ada@lab.test") || strings.Contains(got, "private-value") {
		t.Fatal("context was lost or disclosed an adjacent finding")
	}
}

func TestCompoundSnippetWithCatalogPattern(t *testing.T) {
	rule, err := catalog.DecodeRule([]byte(`
id: city_route
category: PII
action: enforce
pattern: '(?P<from>{{known_city}})/(?P<to>{{known_city}})'
flags: [IGNORECASE]
layout:
  value: $match
  parts: [{hide: {capture: from, type: city}}, {literal: /}, {hide: {capture: to, type: city}}]
`))
	if err != nil {
		t.Fatal(err)
	}
	const field = "москва/Москва"
	hit := journal.Hit{ID: "q1", RuleID: "city_route", Direction: "request", Path: "/input", DecodedStart: len("москва/"), DecodedEnd: len(field)}
	if got := compoundExample(t.Context(), field, hit, []journal.Hit{hit}, rule); got != field {
		t.Fatalf("got %q, want %q", got, field)
	}
}
