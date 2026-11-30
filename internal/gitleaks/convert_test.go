package gitleaks

import (
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/catalog"
	"github.com/andreeyka/llm-guard/engine/domain"
)

const fixture = `[allowlist]
paths = ['vendor']
stopwords = ['example']
[[rules]]
id = 'Test-Key'
description = 'Service key'
regex = '''(?i)(?:key:)([A-Z]+)|(token)'''
tags = ['API Key', 'GITLEAKS']
keywords = ['key:']
entropy = 2.5
[[rules.allowlists]]
regexes = ['^test$']
`

func TestConvert(t *testing.T) {
	result, err := Convert([]byte(fixture), catalog.Catalog{}, "gl_", domain.Observe, "skip")
	if err != nil {
		t.Fatal(err)
	}
	var c catalog.Catalog
	if err := c.Apply(catalog.LayerFile{Data: result.Layer}); err != nil {
		t.Fatal(err)
	}
	if len(c.Rules) != 1 {
		t.Fatal(result)
	}
	r := c.Rules[0]
	if r.ID != "gl_test_key" || r.Action != domain.Observe || r.Layout.Value != "$1" ||
		len(r.Layout.FallbackValues) != 2 || r.Layout.FallbackValues[0] != "$2" || r.Layout.FallbackValues[1] != "$match" ||
		r.Title != "Service key" || strings.Join(r.Tags, ",") != "gitleaks,api-key" || r.MinEntropy != 2.5 ||
		r.Keywords[0].Boundary != "none" || r.Allowlist[0] != "^test$" || r.Stopwords[0] != "example" ||
		!strings.Contains(result.Summary(), "paths") {
		t.Fatal(r, result.Summary())
	}
}

func TestSkippedRules(t *testing.T) {
	for _, tc := range []struct{ fields, reason string }{
		{"path='vendor'", "path"}, {"regex='(?=x)'", "pattern"}, {"regex='(x)'\nsecretGroup=2", "secretGroup"},
		{"regex='ab'\nfuture=true", "future"}, {"regex='ab'\n[rules.allowlist]\ncondition='AND'", "AND"},
		{"regex='ab'\n[[rules.allowlists]]\nregexTarget='line'", "line"},
		{"regex='ab'\n[[rules.allowlists]]\npaths=['a']", "paths"},
		{"regex='ab'\n[[rules.allowlists]]\nregexes=['(?=x)']", "allowlist"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			data := []byte("[[rules]]\nid='demo'\n" + tc.fields)
			res, err := Convert(data, catalog.Catalog{}, "gl_", domain.Disabled, "skip")
			if err != nil || res.Converted != 0 || !strings.Contains(res.Summary(), tc.reason) {
				t.Fatal(res, err)
			}
		})
	}
}

func TestExisting(t *testing.T) {
	data := []byte("[[rules]]\nid='example'\nregex='key=(a)(b)'\nsecretGroup=2\n[rules.allowlist]\nstopwords=['fake']")
	first, err := Convert(data, catalog.Catalog{}, "custom_", domain.Disabled, "skip")
	if err != nil {
		t.Fatal(err)
	}
	var base catalog.Catalog
	if err := base.Apply(catalog.LayerFile{Data: first.Layer}); err != nil {
		t.Fatal(err)
	}
	r := base.Rules[0]
	if r.ID != "custom_example" || r.Layout.Value != "$2" || len(r.Layout.FallbackValues) != 0 || r.Stopwords[0] != "fake" {
		t.Fatal(r)
	}
	for _, tc := range []struct {
		mode    string
		changed bool
		action  domain.RuleAction
		emitted bool
	}{
		{"skip", true, domain.Disabled, false}, {"override", false, domain.Disabled, false},
		{"override", true, domain.Disabled, true}, {"all", false, domain.Observe, true},
	} {
		input := data
		if tc.changed {
			input = []byte(strings.Replace(string(data), "key=", "new=", 1))
		}
		res, err := Convert(input, base, "custom_", domain.Observe, tc.mode)
		if err != nil {
			t.Fatal(err)
		}
		c := base.Clone()
		if err := c.Apply(catalog.LayerFile{Data: res.Layer}); err != nil {
			t.Fatal(err)
		}
		if c.Rules[0].Action != tc.action || (res.Overridden == 1) != tc.emitted || strings.Contains(string(res.Layer), "layout:") ||
			(tc.mode == "override" && strings.Contains(string(res.Layer), "action:")) {
			t.Fatal(tc, string(res.Layer))
		}
	}
}

func TestIndependentUnsupportedFields(t *testing.T) {
	res, err := Convert([]byte(`[[allowlists]]
regexTarget="match"
regexes=["^fake$"]
[[rules]]
id="bad"
regex="x"
[[rules.allowlists]]
commits=["deadbeef"]
[[rules]]
id="whole"
regex='''(?i)key\s+
[A-F0-9]+'''
`), catalog.Catalog{}, "gl_", domain.Observe, "skip")
	if err != nil {
		t.Fatal(err)
	}
	var c catalog.Catalog
	if err := c.Apply(catalog.LayerFile{Data: res.Layer}); err != nil {
		t.Fatal(err)
	}
	if len(c.Rules) != 1 || c.Rules[0].Layout.Value != "$match" || c.Rules[0].Allowlist[0] != "^fake$" || !strings.Contains(res.Summary(), "commits") {
		t.Fatal(res)
	}
}

func TestMatchTarget(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		emitted int
	}{
		{`(?i)\b(key-[a-f]+)$`, 1}, {`key=([a-f]+)`, 0},
	} {
		input := []byte("[[rules]]\nid='match'\nregex='" + tc.pattern + "'\n[rules.allowlist]\nregexTarget='match'\nregexes=['test']")
		res, err := Convert(input, catalog.Catalog{}, "gl_", domain.Observe, "skip")
		if err != nil || res.Converted != tc.emitted {
			t.Fatal(tc, res, err)
		}
	}
}

func TestNormalizedIDsAndDescription(t *testing.T) {
	desc := strings.Repeat("я", 121)
	data := []byte("[[rules]]\nid='serviceAPIKey'\nregex='key'\ndescription='" + desc + "'\n[[rules]]\nid='service-api-key'\nregex='duplicate'")
	res, err := Convert(data, catalog.Catalog{}, "gl_", domain.Observe, "skip")
	if err != nil {
		t.Fatal(err)
	}
	var c catalog.Catalog
	if err := c.Apply(catalog.LayerFile{Data: res.Layer}); err != nil {
		t.Fatal(err)
	}
	if len(c.Rules) != 1 || c.Rules[0].ID != "gl_service_api_key" || c.Rules[0].Description != desc || len([]rune(c.Rules[0].Title)) != 120 || !strings.Contains(res.Summary(), "service-api-key") {
		t.Fatal(res)
	}
}
