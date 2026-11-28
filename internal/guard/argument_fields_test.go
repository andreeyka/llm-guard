package guard

import (
	"encoding/json"
	"strings"
	"testing"

	"llm-guard/internal/catalog"
	"llm-guard/internal/detect"
	"llm-guard/internal/domain"
	"llm-guard/internal/journal"
	"llm-guard/internal/protocol"
)

func TestEnhancedArgumentStringContext(t *testing.T) {
	const args = `{"username":"ivan","city":"Сосновск","timezone":"PST","other":"ivan","metadata":{"comment":"PST" }}`
	body := `{"messages":[{"role":"assistant","content":[{"type":"tool_use","name":"ivan","input":` + args + `}]}]}`
	engine := testEngine(t)
	tr := Turn{MaskStyle: "enhanced"}
	out, err := tr.Mask(t.Context(), engine, domain.Mask, domain.WireFormatClaude, []byte(body))
	if err != nil || len(tr.Occurrences) != 3 || !strings.Contains(string(out), `"name":"ivan"`) || !strings.Contains(string(out), `"other":"ivan","metadata":{"comment":"PST" }`) {
		t.Fatalf("masked: %s, %d hits, %v", out, len(tr.Occurrences), err)
	}
	for _, h := range tr.Occurrences {
		if h.Decoded.Start != 0 || int(h.Decoded.End) != len(h.Original.Reveal()) {
			t.Fatalf("offsets contain the synthetic field label: %#v", h.Decoded)
		}
	}
	var data struct {
		Messages []struct{ Content []json.RawMessage }
	}
	if err := json.Unmarshal(out, &data); err != nil {
		t.Fatal(err)
	}
	res, err := protocol.Demask(t.Context(), []byte(`{"content":[`+string(data.Messages[0].Content[0])+`]}`), domain.WireFormatClaude, &tr)
	if err != nil || !strings.Contains(string(res), args) {
		t.Fatalf("restored %s, %v", res, err)
	}

	c, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	for i, rule := range c.Rules {
		if rule.ID == "city_label" || rule.ID == "timezone_named_abbreviation" || strings.HasPrefix(string(rule.ID), "username") {
			c.Rules[i].Action = domain.Disabled
		}
	}
	disabled, err := detect.New(c)
	if err != nil {
		t.Fatal(err)
	}
	tr = Turn{MaskStyle: "enhanced"}
	out, err = tr.Mask(t.Context(), disabled, domain.Mask, domain.WireFormatClaude, []byte(body))
	if err != nil || string(out) != body {
		t.Fatalf("disabled rule still applied: %s, %v", out, err)
	}
}

func TestContextInEncodedToolArguments(t *testing.T) {
	engine := testEngine(t)
	args := `{"nested":{"city":"New Castle","user":"log.in-7","tz":"PST"},"text":"PST"}`
	quoted, _ := json.Marshal(args)
	body := `{"input":[{"type":"function_call","arguments":` + string(quoted) + `}]}`
	tr := Turn{MaskStyle: "enhanced"}
	out, err := tr.Mask(t.Context(), engine, domain.Mask, domain.WireFormatOpenAIResponses, []byte(body))
	if err != nil || len(tr.Occurrences) != 3 || strings.Contains(string(out), "New Castle") || strings.Contains(string(out), "log.in-7") {
		t.Fatalf("masked: %s, %d hits, %v", out, len(tr.Occurrences), err)
	}
	res, err := protocol.Demask(t.Context(), []byte(strings.Replace(string(out), "\"input\"", "\"output\"", 1)), domain.WireFormatOpenAIResponses, &tr)
	if err != nil || string(res) != strings.Replace(body, "\"input\"", "\"output\"", 1) {
		t.Fatalf("restored: %s, %v", res, err)
	}
}

func TestCoordinateArgumentFieldsInClassicAndRedact(t *testing.T) {
	engine := testEngine(t)
	const item = `{"type":"function_call","arguments":"{\"geohash\":\"u09tunqu\",\"plus_code\":\"CWC8+R9\",\"gps\":\"55, 37\",\"user\":\"ivan\"}"}`
	body := []byte(`{"input":[` + item + `]}`)
	ctx := t.Context()
	for _, mode := range []domain.Mode{domain.Mask, domain.Redact} {
		tr := Turn{}
		got, err := tr.Mask(ctx, engine, mode, domain.WireFormatOpenAIResponses, body)
		if err != nil || len(tr.Occurrences) != 3 || strings.Contains(string(got), "u09tunqu") || strings.Contains(string(got), "CWC8+R9") || strings.Contains(string(got), "55, 37") || !strings.Contains(string(got), "ivan") {
			t.Fatalf("mode %v: %s %v", mode, got, err)
		}
		if mode != domain.Mask {
			continue
		}
		cache := cacheForFragments(t)
		for repeat := range 2 {
			warm := Turn{cache: cache, revision: "fixture"}
			out, err := warm.Mask(ctx, engine, mode, domain.WireFormatOpenAIResponses, body)
			if err != nil || string(out) != string(got) || len(warm.Occurrences) != 3 {
				t.Fatalf("cache run %d: %s %v", repeat, out, err)
			}
			warm.publishCache()
			key := fragmentKey(cache, warm.Key, warm.revision, domain.WireFormatOpenAIResponses, "input", []byte(item))
			if publishedFragment(cache, key) == nil {
				t.Fatal("item not cached")
			}
		}
	}
	tr := Turn{}
	hits, _, err := tr.Observe(ctx, engine, domain.WireFormatOpenAIResponses, body)
	if err != nil || len(hits) != 3 {
		t.Fatalf("observed %d: %v", len(hits), err)
	}
}

func TestNamedArgumentRulePolicy(t *testing.T) {
	builtins, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	var rules []catalog.Rule
	const path = "/messages/0/content/0/input"
	for _, r := range builtins.Rules {
		r.Scope = catalog.Scope{Endpoints: []string{"claude"}, ExcludePaths: []string{path + "/excluded/**"}}
		switch r.ID {
		case "username_label":
			rules = append(rules, r)
			r.ID = "username_duplicate"
		case "timezone_named_abbreviation":
			r.Action = domain.Observe
		default:
			continue
		}
		rules = append(rules, r)
	}
	engine, err := detect.New(catalog.Catalog{Rules: rules, Exceptions: []catalog.Exception{
		{Value: "guest", Types: []domain.EntityType{domain.EntityTypeUsername}},
		{Value: "EST", Rules: []domain.RuleID{"timezone_named_abbreviation"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	const body = `{"messages":[{"role":"assistant","content":[{"type":"tool_use","name":"f","input":{"user":"ivan","tz":"PST","public":{"user":"GUEST","tz":"EST"},"excluded":{"user":"anna","tz":"CET"}}}]}]}`
	for _, endpoint := range []string{"claude", "compatible"} {
		tr := Turn{MaskStyle: "enhanced", endpoint: endpoint}
		out, err := tr.Mask(t.Context(), engine, domain.Mask, domain.WireFormatClaude, []byte(body))
		if err != nil {
			t.Fatal(err)
		}
		observed, err := tr.ObserveRules(t.Context(), engine.Observer(), domain.WireFormatClaude, []byte(body), domain.DefaultWorkLimits())
		if err != nil {
			t.Fatal(err)
		}
		if endpoint == "compatible" {
			if string(out) != body || len(tr.Occurrences) != 0 || len(tr.Shadowed) != 0 || len(observed) != 0 {
				t.Fatalf("outside endpoint scope: %s, masked %+v, shadowed %+v, observed %+v", out, tr.Occurrences, tr.Shadowed, observed)
			}
			continue
		}
		if len(tr.Occurrences) != 1 || tr.Occurrences[0].Path != path+"/user" || tr.Occurrences[0].RuleID != "username_label" || string(out) != strings.Replace(body, "ivan", string(tr.Occurrences[0].Replacement), 1) {
			t.Fatalf("masked %s, hits %+v", out, tr.Occurrences)
		}
		if len(tr.Shadowed) != 1 || tr.Shadowed[0] != (domain.Shadowed{Rule: "username_duplicate", By: "username_label", Count: 1}) {
			t.Fatalf("shadowed %+v", tr.Shadowed)
		}
		if len(observed) != 1 || !observed[0].Observed || observed[0].Path != path+"/tz" || observed[0].Replacement != "" || body[observed[0].Source.Start:observed[0].Source.End] != "PST" {
			t.Fatalf("observed %+v", observed)
		}
		for _, raw := range []string{`{"metadata":{"user_name":"sensitive"}}`, `{"metadata":{"tz":"PST"}}`} {
			if privateCopy(t.Context(), engine, journal.LimitedBody(raw), &tr).Available {
				t.Fatalf("retained original argument in private journal: %s", raw)
			}
		}
		masked := `{"metadata":{"user_name":"` + string(tr.Occurrences[0].Replacement) + `","tz":"EST"}}`
		if !privateCopy(t.Context(), engine, journal.LimitedBody(masked), &tr).Available {
			t.Fatalf("missing safe masked copy: %s", masked)
		}
	}
}

func TestObserveRulesSkipsInheritedAliasesInTextAndToolArguments(t *testing.T) {
	c, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range c.Rules {
		if r.ID == "username_label" {
			trial := r
			trial.ID, trial.Action = "username_trial", domain.Observe
			c.Rules = []catalog.Rule{r, trial}
			break
		}
	}
	engine, err := detect.New(c)
	if err != nil {
		t.Fatal(err)
	}
	parent := Turn{MaskStyle: "enhanced"}
	format := domain.WireFormatClaude
	_, err = parent.Mask(t.Context(), engine, domain.Mask, format, []byte(`{"messages":[{"role":"user","content":"username=ivan"}]}`))
	if err != nil || len(parent.Occurrences) != 1 {
		t.Fatalf("initial mask: %+v, %v", parent.Occurrences, err)
	}
	name := string(parent.Occurrences[0].Replacement)
	body := `{"messages":[{"role":"assistant","content":[{"type":"text","text":"username=` + name + `"},{"type":"tool_use","name":"f","input":{"user":"` + name + `","fresh":{"user":"anna"}}}]}]}`
	child := Turn{MaskStyle: "enhanced", Snapshot: parent.Snapshot}
	_, err = child.Mask(t.Context(), engine, domain.Mask, format, []byte(body))
	if err != nil || len(child.Occurrences) != 1 {
		t.Fatalf("follow-up mask: %+v, %v", child.Occurrences, err)
	}
	seen, err := child.ObserveRules(t.Context(), engine.Observer(), format, []byte(body), domain.DefaultWorkLimits())
	if err != nil || len(seen) != 1 || seen[0].Original.Reveal() != "anna" || seen[0].CoveredBy != "username_label" {
		t.Fatalf("follow-up observations: %+v, %v", seen, err)
	}
}
