package maskcore

import (
	"encoding/json"
	"github.com/andreeyka/llm-guard/engine/internal/alias"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/detect"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/protocol"
)

// rulesFrom builds an engine from the built-in rules that keep returns true
// for. keep may change the rule it is given.
func rulesFrom(t *testing.T, exceptions []catalog.Exception, keep func(*catalog.Rule) bool) *detect.Engine {
	t.Helper()
	builtins, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	var rules []catalog.Rule
	for _, r := range builtins.Rules {
		if keep(&r) {
			rules = append(rules, r)
		}
	}
	engine, err := detect.New(catalog.Catalog{Rules: rules, Exceptions: exceptions})
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

func TestArgumentFieldRules(t *testing.T) {
	const args = `{"username":"ivan","city":"Сосновск","timezone":"PST","other":"ivan","metadata":{"comment":"PST" }}`
	body := `{"messages":[{"role":"assistant","content":[{"type":"tool_use","name":"ivan","input":` + args + `}]}]}`
	for _, style := range []*alias.Set{builtinMasks(t), aliasMasks(t)} {
		tr := Turn{Masks: style}
		out, err := tr.Mask(t.Context(), testEngine(t), domain.Mask, domain.WireFormatClaude, []byte(body))
		if err != nil || len(tr.Occurrences) != 3 || !strings.Contains(string(out), `"name":"ivan"`) || !strings.Contains(string(out), `"other":"ivan","metadata":{"comment":"PST" }`) {
			t.Fatalf("%+v masked: %s, %d hits, %v", style, out, len(tr.Occurrences), err)
		}
		for _, h := range tr.Occurrences {
			if !strings.HasSuffix(string(h.RuleID), "_field") || h.Decoded.Start != 0 || int(h.Decoded.End) != len(h.Original.Reveal()) {
				t.Fatalf("not a whole-value field finding: %+v", h)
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
	}
	// The member name is the only context: without the field rules the values pass.
	withoutFields := rulesFrom(t, nil, func(r *catalog.Rule) bool { return r.Field == nil })
	tr := Turn{Masks: aliasMasks(t)}
	out, err := tr.Mask(t.Context(), withoutFields, domain.Mask, domain.WireFormatClaude, []byte(body))
	if err != nil || string(out) != body {
		t.Fatalf("a text rule read a field value: %s, %v", out, err)
	}
}

func TestFieldRulesInEncodedToolArguments(t *testing.T) {
	args := `{"nested":{"city":"New Castle","user":"log.in-7","tz":"PST"},"text":"PST"}`
	quoted, _ := json.Marshal(args)
	body := `{"input":[{"type":"function_call","arguments":` + string(quoted) + `}]}`
	tr := Turn{Masks: aliasMasks(t)}
	out, err := tr.Mask(t.Context(), testEngine(t), domain.Mask, domain.WireFormatOpenAIResponses, []byte(body))
	if err != nil || len(tr.Occurrences) != 3 || strings.Contains(string(out), "New Castle") || strings.Contains(string(out), "log.in-7") {
		t.Fatalf("masked: %s, %d hits, %v", out, len(tr.Occurrences), err)
	}
	res, err := protocol.Demask(t.Context(), []byte(strings.Replace(string(out), "\"input\"", "\"output\"", 1)), domain.WireFormatOpenAIResponses, &tr)
	if err != nil || string(res) != strings.Replace(body, "\"input\"", "\"output\"", 1) {
		t.Fatalf("restored: %s, %v", res, err)
	}
}

// Field rules do not depend on the style, and cached fragments replay them.
func TestFieldRulesInClassicRedactAndCache(t *testing.T) {
	engine := testEngine(t)
	const item = `{"type":"function_call","arguments":"{\"geohash\":\"u09tunqu\",\"plus_code\":\"CWC8+R9\",\"gps\":\"55, 37\",\"user\":\"ivan\"}"}`
	body := []byte(`{"input":[` + item + `]}`)
	ctx := t.Context()
	for _, mode := range []domain.Mode{domain.Mask, domain.Redact} {
		tr := Turn{}
		got, err := tr.Mask(ctx, engine, mode, domain.WireFormatOpenAIResponses, body)
		if err != nil || len(tr.Occurrences) != 4 {
			t.Fatalf("mode %v: %s %v", mode, got, err)
		}
		for _, value := range []string{"u09tunqu", "CWC8+R9", "55, 37", "ivan"} {
			if strings.Contains(string(got), value) {
				t.Fatalf("mode %v left %q: %s", mode, value, got)
			}
		}
		if mode != domain.Mask {
			continue
		}
		cache := cacheForFragments(t)
		for repeat := range 2 {
			warm := Turn{Cache: cache, Revision: "fixture"}
			out, err := warm.Mask(ctx, engine, mode, domain.WireFormatOpenAIResponses, body)
			if err != nil || string(out) != string(got) || len(warm.Occurrences) != 4 {
				t.Fatalf("cache run %d: %s %v", repeat, out, err)
			}
			warm.PublishCache()
			key := fragmentKey(cache, warm.Key, warm.Revision, domain.WireFormatOpenAIResponses, "input", []byte(item))
			if publishedFragment(cache, key) == nil {
				t.Fatal("item not cached")
			}
		}
	}
	tr := Turn{}
	hits, _, err := tr.Observe(ctx, engine, domain.WireFormatOpenAIResponses, body)
	if err != nil || len(hits) != 4 {
		t.Fatalf("observed %d: %v", len(hits), err)
	}
}

// Scope, exceptions and observation treat a field rule like any other rule.
func TestFieldRulePolicy(t *testing.T) {
	const path = "/messages/0/content/0/input"
	engine := rulesFrom(t, []catalog.Exception{
		{Value: "guest", Types: []domain.EntityType{domain.EntityTypeUsername}},
		{Value: "EST", Rules: []domain.RuleID{"timezone_field"}},
	}, func(r *catalog.Rule) bool {
		r.Scope = catalog.Scope{Endpoints: []string{"claude"}, ExcludePaths: []string{path + "/excluded/**"}}
		if r.ID == "timezone_field" {
			r.Action = domain.Observe
		}
		return r.ID == "username_field" || r.ID == "timezone_field"
	})
	const body = `{"messages":[{"role":"assistant","content":[{"type":"tool_use","name":"f","input":{"user":"ivan","tz":"PST","public":{"user":"GUEST","tz":"EST"},"excluded":{"user":"anna","tz":"CET"}}}]}]}`
	for _, endpoint := range []string{"claude", "compatible"} {
		tr := Turn{Masks: aliasMasks(t), Endpoint: endpoint}
		out, err := tr.Mask(t.Context(), engine, domain.Mask, domain.WireFormatClaude, []byte(body))
		if err != nil {
			t.Fatal(err)
		}
		observed, err := tr.ObserveRules(t.Context(), engine.Observer(), domain.WireFormatClaude, []byte(body), domain.DefaultWorkLimits())
		if err != nil {
			t.Fatal(err)
		}
		if endpoint == "compatible" {
			if string(out) != body || len(tr.Occurrences) != 0 || len(observed) != 0 {
				t.Fatalf("outside endpoint scope: %s, masked %+v, observed %+v", out, tr.Occurrences, observed)
			}
			continue
		}
		if len(tr.Occurrences) != 1 || tr.Occurrences[0].Path != path+"/user" || tr.Occurrences[0].RuleID != "username_field" || string(out) != strings.Replace(body, "ivan", string(tr.Occurrences[0].Replacement), 1) {
			t.Fatalf("masked %s, hits %+v", out, tr.Occurrences)
		}
		if len(observed) != 1 || !observed[0].Observed || observed[0].Path != path+"/tz" || body[observed[0].Source.Start:observed[0].Source.End] != "PST" {
			t.Fatalf("observed %+v", observed)
		}
		for _, raw := range []string{`{"metadata":{"user_name":"sensitive"}}`, `{"metadata":{"tz":"PST"}}`} {
			if RevealsNothing(t.Context(), engine, []byte(raw), &tr, 1<<20, domain.DefaultWorkLimits()) {
				t.Fatalf("retained original argument in private journal: %s", raw)
			}
		}
		masked := `{"metadata":{"user_name":"` + string(tr.Occurrences[0].Replacement) + `","tz":"EST"}}`
		if !RevealsNothing(t.Context(), engine, []byte(masked), &tr, 1<<20, domain.DefaultWorkLimits()) {
			t.Fatalf("missing safe masked copy: %s", masked)
		}
	}
}

func TestFieldRuleShadowsItsDuplicate(t *testing.T) {
	builtins, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	var rules []catalog.Rule
	for _, r := range builtins.Rules {
		if r.ID == "username_field" {
			duplicate := r
			// Equal rules tie on rank: the smaller rule ID wins.
			duplicate.ID = "username_field_copy"
			rules = append(rules, r, duplicate)
		}
	}
	engine, err := detect.New(catalog.Catalog{Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	tr := Turn{}
	_, err = tr.Mask(t.Context(), engine, domain.Mask, domain.WireFormatClaude, []byte(`{"messages":[{"role":"assistant","content":[{"type":"tool_use","name":"f","input":{"user":"ivan"}}]}]}`))
	if err != nil || len(tr.Occurrences) != 1 || len(tr.Shadowed) != 1 || tr.Shadowed[0] != (domain.Shadowed{Rule: "username_field_copy", By: "username_field", Count: 1}) {
		t.Fatalf("hits %+v, shadowed %+v, %v", tr.Occurrences, tr.Shadowed, err)
	}
}

func TestObserveRulesSkipsInheritedAliasesInTextAndToolArguments(t *testing.T) {
	engine := rulesFrom(t, nil, func(r *catalog.Rule) bool { return r.ID == "username_label" || r.ID == "username_field" })
	trial := rulesFrom(t, nil, func(r *catalog.Rule) bool {
		if r.ID != "username_field" {
			return false
		}
		r.ID, r.Action = "username_trial", domain.Observe
		return true
	})
	parent := Turn{Masks: aliasMasks(t)}
	format := domain.WireFormatClaude
	_, err := parent.Mask(t.Context(), engine, domain.Mask, format, []byte(`{"messages":[{"role":"user","content":"username=ivan"}]}`))
	if err != nil || len(parent.Occurrences) != 1 {
		t.Fatalf("initial mask: %+v, %v", parent.Occurrences, err)
	}
	name := string(parent.Occurrences[0].Replacement)
	body := `{"messages":[{"role":"assistant","content":[{"type":"text","text":"username=` + name + `"},{"type":"tool_use","name":"f","input":{"user":"` + name + `","fresh":{"user":"anna"}}}]}]}`
	child := Turn{Masks: aliasMasks(t), Snapshot: parent.Snapshot}
	_, err = child.Mask(t.Context(), engine, domain.Mask, format, []byte(body))
	if err != nil || len(child.Occurrences) != 1 || child.Occurrences[0].Original.Reveal() != "anna" {
		t.Fatalf("follow-up mask: %+v, %v", child.Occurrences, err)
	}
	seen, err := child.ObserveRules(t.Context(), trial.Observer(), format, []byte(body), domain.DefaultWorkLimits())
	if err != nil || len(seen) != 1 || seen[0].Original.Reveal() != "anna" || seen[0].CoveredBy != "username_field" {
		t.Fatalf("follow-up observations: %+v, %v", seen, err)
	}
}
