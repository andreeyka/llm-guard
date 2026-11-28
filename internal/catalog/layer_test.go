package catalog

import (
	"errors"
	"strings"
	"testing"

	"llm-guard/internal/domain"
	catalogdata "llm-guard/rules"

	"gopkg.in/yaml.v3"
)

func layer(name, rules string) LayerFile {
	return LayerFile{Name: name, Data: []byte("version: 2\nrules:\n" + rules)}
}

func rule(t *testing.T, c Catalog, id domain.RuleID) Rule {
	t.Helper()
	i := c.Index(id)
	if i < 0 {
		t.Fatalf("%s missing", id)
	}
	return c.Rules[i]
}

func TestBuiltinRulesCarryTheirSet(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if s := c.Sources["email"]; !s.Builtin || s.Set != "pii" || s.File != "" {
		t.Fatalf("email source = %+v", s)
	}
	if s := c.Sources["gl_cloudflare_origin_ca_key"]; s.Set != "secrets_gitleaks" {
		t.Fatalf("gitleaks source = %+v", s)
	}
}

func TestOverrideIsAPatch(t *testing.T) {
	base, _ := Load()
	email := rule(t, base, "email")
	c, err := LoadLayerFiles(catalogdata.FS, []LayerFile{
		layer("a.yaml", "  - {id: email, override: true, min_length: 7, tags: [contact]}\n"),
		layer("b.yaml", "  - {id: email, override: true, action: disabled}\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	got := rule(t, c, "email")
	if got.Pattern != email.Pattern || got.MinLength != 7 || got.Action != domain.Disabled || len(got.Tags) != 1 {
		t.Fatalf("patched email = %+v", got)
	}
	if s := c.Sources["email"]; s.File != "b.yaml" || strings.Join(s.Layers, ",") != "a.yaml,b.yaml" || !s.Builtin {
		t.Fatalf("source = %+v", s)
	}
}

func TestLayerErrorsNameTheFile(t *testing.T) {
	for name, entry := range map[string]string{
		"missing":   "  - {id: nope, override: true, action: disabled}\n",
		"duplicate": "  - {id: email, category: PII, action: enforce, pattern: x, layout: {value: $match, parts: [{hide: {capture: $value, type: email}}]}}\n",
		"field":     "  - {id: email, override: true, colour: red}\n",
		"twice":     "  - {id: email, override: true, action: disabled}\n  - {id: email, override: true, action: enforce}\n",
	} {
		_, err := LoadLayerFiles(catalogdata.FS, []LayerFile{layer("local.yaml", entry)})
		var le *LayerError
		var ce *ConfigError
		if !errors.As(err, &le) || le.File != "local.yaml" || !errors.As(err, &ce) || ce.RuleID == "" {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestLegacyOriginIsIgnored(t *testing.T) {
	c, err := LoadLayerFiles(catalogdata.FS, []LayerFile{layer("local.yaml",
		"  - {id: inv, origin: custom, category: PII, action: enforce, pattern: 'INV-[0-9]+', layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}}\n")})
	if err != nil {
		t.Fatal(err)
	}
	src, _ := c.EffectiveYAML()
	if strings.Contains(src["inv"], "origin") {
		t.Fatalf("origin kept: %s", src["inv"])
	}
	if _, err := DecodeRule([]byte(src["inv"] + "origin: go-baseline\n")); err != nil {
		t.Fatal(err)
	}
}

func TestDiffRoundTrips(t *testing.T) {
	base, _ := Load()
	for _, id := range []domain.RuleID{"email", "openai_api_key", "aws_secret_access_key"} {
		b := rule(t, base, id)
		next := b
		next.Action = domain.Disabled
		next.Flags = nil
		next.Boundary = ""
		next.MinEntropy = 0
		next.Tags = []string{"x"}
		next.Allowlist = []string{"example"}
		patch, err := Diff(b, next)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Patch(b, patch)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		want, _ := yaml.Marshal(next)
		have, _ := yaml.Marshal(got)
		if string(want) != string(have) {
			t.Fatalf("%s: patch %s\nwant %s\ngot %s", id, mustYAML(patch), want, have)
		}
		if same, _ := Diff(b, b); len(same.Content) != 0 {
			t.Fatalf("%s: equal rules differ: %s", id, mustYAML(same))
		}
	}
}

func mustYAML(n *yaml.Node) string { b, _ := yaml.Marshal(n); return string(b) }

func TestMetadataValidation(t *testing.T) {
	base, _ := Load()
	email := rule(t, base, "email")
	for field, mutate := range map[string]func(*Rule){
		"title":             func(r *Rule) { r.Title = "two\nlines" },
		"tags[0]":           func(r *Rule) { r.Tags = []string{"Upper"} },
		"tags[1]":           func(r *Rule) { r.Tags = []string{"a", "a"} },
		"examples.match[0]": func(r *Rule) { r.Examples = &Examples{Match: []string{""}} },
	} {
		r := email
		mutate(&r)
		var ce *ConfigError
		if err := r.Validate(); !errors.As(err, &ce) || ce.Field != field {
			t.Errorf("%s: err = %v", field, err)
		}
	}
}
