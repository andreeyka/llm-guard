package catalog

import (
	"errors"
	"strings"
	"testing"
	"testing/fstest"

	catalogdata "github.com/andreeyka/llm-guard/engine/internal/builtin"
	"github.com/andreeyka/llm-guard/engine/internal/domain"

	"gopkg.in/yaml.v3"
)

func layer(name, rules string) LayerFile {
	return LayerFile{Name: name, Data: []byte("version: 4\nrules:\n" + rules)}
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

func TestUnknownRuleKeyIsRejected(t *testing.T) {
	_, err := LoadLayerFiles(catalogdata.FS, []LayerFile{layer("local.yaml",
		"  - {id: inv, origin: custom, category: PII, action: enforce, pattern: 'INV-[0-9]+', layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}}\n")})
	if err == nil {
		t.Fatal("accepted a rule with an unknown key")
	}
	if _, err := DecodeRule([]byte("id: inv\norigin: go-baseline\ncategory: PII\naction: enforce\npattern: x\nlayout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}\n")); err == nil {
		t.Fatal("accepted origin")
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

func TestScopeLayers(t *testing.T) {
	base, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	apply := func(scope string) (Catalog, error) {
		c := base.Clone()
		err := c.Apply(layer("local.yaml", "  - {id: email, override: true, scope: "+scope+"}"))
		return c, err
	}
	scoped, err := apply("{immutable: false, endpoints: [team], paths: ['/input/**'], exclude_paths: ['/input/*/output']}")
	if err != nil {
		t.Fatal(err)
	}
	b, s := rule(t, base, "email"), rule(t, scoped, "email")
	if s.Scope.Immutable == nil || *s.Scope.Immutable || s.Scope.Endpoints[0] != "team" || s.Scope.Paths[0] != "/input/**" || s.Scope.ExcludePaths[0] != "/input/*/output" {
		t.Fatalf("scope = %+v", s.Scope)
	}
	for _, pair := range [][2]Rule{{b, s}, {s, b}} {
		patch, err := Diff(pair[0], pair[1])
		if err != nil {
			t.Fatal(err)
		}
		got, err := Patch(pair[0], patch)
		if err != nil {
			t.Fatal(err)
		}
		if diff, err := Diff(got, pair[1]); err != nil || len(diff.Content) != 0 {
			t.Fatal("failed scope round trip", err)
		}
	}
	empty, err := apply("{paths: [], endpoints: []}")
	if err != nil {
		t.Fatal(err)
	}
	if diff, err := Diff(b, rule(t, empty, "email")); err != nil || len(diff.Content) != 0 {
		t.Fatal("empty scope differs from absent", err)
	}
	for field, scope := range map[string]string{
		"scope.paths[1]":         "{paths: ['/input', 'input/**']}",
		"scope.exclude_paths[0]": "{exclude_paths: ['']}",
		"scope.endpoints[0]":     "{endpoints: ['']}",
		"scope.paths[0]":         "{paths: [42]}",
		"scope.immutable":        "{immutable: nope}",
		"scope.typo":             "{typo: []}",
	} {
		_, err := apply(scope)
		var ce *ConfigError
		var le *LayerError
		if !errors.As(err, &le) || le.File != "local.yaml" || !errors.As(err, &ce) || ce.RuleID != "email" || ce.Field != field {
			t.Errorf("%s: %v", field, err)
		}
	}
}

func TestConsoleDeadlineIsLayerMetadata(t *testing.T) {
	patch := "  - {id: email, override: true, action: observe, expires: 2026-12-01T18:00:00Z}\n"
	c, err := LoadLayerFiles(catalogdata.FS, []LayerFile{layer("console-rules.yaml", patch)})
	if err != nil {
		t.Fatal(err)
	}
	source, err := c.EffectiveYAML()
	if err != nil || strings.Contains(source["email"], "expires") || rule(t, c, "email").Action != domain.Observe {
		t.Fatal(source["email"], err)
	}
	for _, bad := range []LayerFile{
		layer("project.yaml", patch),
		layer("console-rules.yaml", strings.Replace(patch, "expires:", "restore_action: invalid, expires:", 1)),
		layer("console-rules.yaml", "  - {id: email, override: true, action: disabled, restore_action: observe}"),
		layer("console-rules.yaml", strings.Replace(patch, "id: email", "id: missing, aciton: observe", 1)),
		layer("console-rules.yaml", strings.Replace(patch, "18:00:00Z", "18:00:00", 1)),
		layer("console-rules.yaml", strings.Replace(patch, "observe", "enforce", 1)),
		layer("console-rules.yaml", strings.Replace(patch, "expires:", "expire:", 1)),
		layer("console-rules.yaml", strings.Replace(patch, "18:00:00Z", "18:00:00+24:60", 1)),
	} {
		if _, err := LoadLayerFiles(catalogdata.FS, []LayerFile{bad}); err == nil {
			t.Fatal("accepted invalid layer", bad.Name, string(bad.Data))
		}
	}
}

func TestConsoleDeadlineUsesLastLayer(t *testing.T) {
	project := layer("project.yaml", "  - {id: inventory, category: PII, action: enforce, pattern: 'INV-[0-9]+', layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}}\n")
	console := layer(ConsoleFile, "  - {id: inventory, override: true, action: disabled, expires: 2026-12-01T18:00:00Z}\n")
	c, err := LoadLayers(catalogdata.FS, fstest.MapFS{project.Name: {Data: project.Data}, console.Name: {Data: console.Data}})
	if err != nil || len(c.Orphans) != 0 || rule(t, c, "inventory").Action != domain.Disabled {
		t.Fatal(c.Orphans, err)
	}
}

func TestEmptyConsoleLayer(t *testing.T) {
	for _, data := range []string{"", "# no entries\n"} {
		if _, err := LoadLayerFiles(catalogdata.FS, []LayerFile{{Name: ConsoleFile, Data: []byte(data)}}); err != nil {
			t.Fatal(err)
		}
	}
}
