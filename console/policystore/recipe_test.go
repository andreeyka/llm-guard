package policystore

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/andreeyka/llm-guard/engine/rules"
)

func ptr[T any](v T) *T { return &v }

func secretRule(id string, rec RuleRecipe) CustomRule {
	return CustomRule{ID: id, Group: "acme", Title: "ACME " + id, Category: "SECRETS", Action: ActionEnforce, Tier: "core", Priority: 10, Tags: []string{"custom"}, Recipe: rec}
}

// engineAccepts checks a compiled rule against the engine's current rule
// decoder, minus the v3 grouping keys it does not know yet.
func engineAccepts(t *testing.T, rule map[string]any) {
	t.Helper()
	clean := map[string]any{}
	for k, v := range rule {
		if k != "group" && k != "tier" && k != "priority" {
			clean[k] = v
		}
	}
	data, err := yaml.Marshal(clean)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rules.DecodeRule(data); err != nil {
		t.Fatalf("engine rejected compiled rule: %v\n%s", err, data)
	}
}

func compileOK(t *testing.T, r CustomRule) map[string]any {
	t.Helper()
	out, err := CompileRecipe(r)
	if err != nil {
		t.Fatal(err)
	}
	pattern := out["pattern"].(string)
	if _, err := regexp.Compile(pattern); err != nil {
		t.Fatalf("pattern %q does not compile: %v", pattern, err)
	}
	engineAccepts(t, out)
	// Deterministic: compiling again yields identical bytes.
	again, _ := CompileRecipe(r)
	a, _ := json.Marshal(out)
	b, _ := json.Marshal(again)
	if string(a) != string(b) {
		t.Fatalf("non-deterministic output:\n%s\n%s", a, b)
	}
	return out
}

func mustMatch(t *testing.T, out map[string]any, text, wantValue string) {
	t.Helper()
	pattern := out["pattern"].(string)
	if flags, ok := out["flags"].([]string); ok && len(flags) > 0 {
		pattern = flagPrefix(flags) + pattern
	}
	re := regexp.MustCompile(pattern)
	m := re.FindStringSubmatch(text)
	if m == nil {
		t.Fatalf("%q does not match %s", text, pattern)
	}
	value := out["layout"].(map[string]any)["value"].(string)
	got := m[0]
	if value == "$1" {
		got = m[1]
	}
	if got != wantValue {
		t.Fatalf("value of %q = %q, want %q (pattern %s)", text, got, wantValue, pattern)
	}
}

func mustNotMatch(t *testing.T, out map[string]any, text string) {
	t.Helper()
	pattern := out["pattern"].(string)
	if flags, ok := out["flags"].([]string); ok && len(flags) > 0 {
		pattern = flagPrefix(flags) + pattern
	}
	if regexp.MustCompile(pattern).MatchString(text) {
		t.Fatalf("%q unexpectedly matches %s", text, pattern)
	}
}

func TestCompileTokenPrefix(t *testing.T) {
	r := secretRule("acme_token", RuleRecipe{
		Kind:        KindTokenPrefix,
		TokenPrefix: &TokenPrefixRecipe{Prefixes: []string{"acme_", "acme_live."}, Charset: CharsetBase64URL, MinLen: 20, MaxLen: 40, CaseSensitive: true},
		MinEntropy:  3, Keywords: []string{"acme"}, UseDefaultDampeners: true, ContextDampeners: []string{"docs"},
		Checks:   []string{"mixed_chars"},
		Scope:    &RecipeScope{Endpoints: []string{"openai.chat"}, Paths: []string{"/messages"}, Immutable: ptr(true)},
		Examples: &RecipeExamples{Match: []string{"token acme_live.AbCdEfGhIjKlMnOpQrSt9"}, Skip: []string{"acme_short"}},
	})
	out := compileOK(t, r)
	if got, want := out["pattern"], `(?:acme_live\.|acme_)[A-Za-z0-9_\-]{20,40}`; got != want {
		t.Fatalf("pattern = %s, want %s", got, want)
	}
	if out["boundary"] != "word" || out["group"] != "acme" || out["tier"] != "core" || out["priority"] != 10 || out["min_entropy"] != 3.0 {
		t.Fatalf("unexpected rule: %#v", out)
	}
	if d := out["context_dampeners"].([]string); d[0] != "docs" || len(d) != 1+len(DefaultContextDampeners) {
		t.Fatalf("dampeners = %v", d)
	}
	if kw := out["keywords"].([]any)[0].(map[string]any); kw["value"] != "acme" || kw["boundary"] != "both" {
		t.Fatalf("keywords = %v", out["keywords"])
	}
	if s := out["scope"].(map[string]any); s["immutable"] != true {
		t.Fatalf("scope = %v", s)
	}
	mustMatch(t, out, "x acme_AbCdEfGhIjKlMnOpQrSt y", "acme_AbCdEfGhIjKlMnOpQrSt")
	mustNotMatch(t, out, "ACME_AbCdEfGhIjKlMnOpQrSt") // case-sensitive prefix

	// Case-insensitive prefix and a custom charset with class metacharacters.
	r.Recipe.TokenPrefix = &TokenPrefixRecipe{Prefixes: []string{"tk-"}, Charset: CharsetCustom, CustomCharset: "ab]-^\\", MinLen: 4, MaxLen: 4}
	r.Recipe.Examples = nil
	out = compileOK(t, r)
	if got, want := out["pattern"], `(?i:tk-)[\-\\\]\^ab]{4}`; got != want {
		t.Fatalf("pattern = %s, want %s", got, want)
	}
	mustMatch(t, out, `TK-a]^\`, `TK-a]^\`)
}

func TestCompileKeyValue(t *testing.T) {
	r := secretRule("acme_kv", RuleRecipe{
		Kind:     KindKeyValue,
		KeyValue: &KeyValueRecipe{Keys: []string{"acme_secret", "acme key"}, AllowQuotes: true, CaseInsensitive: true, MinLen: 6},
		Examples: &RecipeExamples{Match: []string{`ACME_SECRET = "s3cr3t-value"`}},
	})
	out := compileOK(t, r)
	if got, want := out["pattern"], "(?i:acme_secret|acme[ \\t]+key)[ \\t]*(?::|=)[ \\t]*[\"']?([^\\s\"'`,;]{6,})[\"']?"; got != want {
		t.Fatalf("pattern = %s, want %s", got, want)
	}
	if out["layout"].(map[string]any)["value"] != "$1" {
		t.Fatal("key_value must mask the value capture")
	}
	mustMatch(t, out, `config: acme  key: 'hunter22'`, "hunter22")
	mustMatch(t, out, `acme_secret=abcdef`, "abcdef")
	mustNotMatch(t, out, `acme_secret=abc`)

	r.Recipe.KeyValue = &KeyValueRecipe{Keys: []string{"pin"}, Separators: []string{"=>"}, ValueCharset: CharsetDigits, MinLen: 4, MaxLen: 4}
	r.Recipe.Examples = nil
	out = compileOK(t, r)
	mustMatch(t, out, `pin => 1234`, "1234")
	mustNotMatch(t, out, `PIN => 1234`)
}

func TestCompilePhraseValue(t *testing.T) {
	r := secretRule("spoken_password", RuleRecipe{
		Kind:        KindPhraseValue,
		PhraseValue: &PhraseValueRecipe{Phrases: []string{"my password is", "мой пароль"}, ValuePattern: `\S{6,64}`, CaseInsensitive: true},
		Examples:    &RecipeExamples{Match: []string{"My  Password is hunter2!"}},
	})
	out := compileOK(t, r)
	if got, want := out["pattern"], `(?i:мой[ \t]+пароль|my[ \t]+password[ \t]+is)[ \t]*[:=—-]?[ \t]*(\S{6,64})`; got != want {
		t.Fatalf("pattern = %s, want %s", got, want)
	}
	mustMatch(t, out, "мой пароль: qwerty123", "qwerty123")
}

func TestCompileJSONField(t *testing.T) {
	r := CustomRule{ID: "employee_id_field", Category: "PII", Action: ActionObserve, Recipe: RuleRecipe{
		Kind:       KindJSONField,
		JSONField:  &JSONFieldRecipe{FieldKeys: []string{"employee_id", "табельный номер"}, ValuePattern: `E[0-9]{6}`, CaseInsensitive: true},
		EntityType: "asset_id",
		Examples:   &RecipeExamples{Match: []string{"e123456"}, Skip: []string{"E12"}},
	}}
	out := compileOK(t, r)
	if out["pattern"] != `E[0-9]{6}` || out["flags"].([]string)[0] != "IGNORECASE" {
		t.Fatalf("rule = %#v", out)
	}
	if keys := out["field"].(map[string]any)["keys"].([]string); len(keys) != 2 {
		t.Fatalf("field = %v", out["field"])
	}
	if typ := out["layout"].(map[string]any)["parts"].([]any)[0].(map[string]any)["hide"].(map[string]any)["type"]; typ != "asset_id" {
		t.Fatalf("hide type = %v", typ)
	}
	// Field examples must match the whole value.
	r.Recipe.Examples = &RecipeExamples{Match: []string{"id E123456 here"}}
	if _, err := CompileRecipe(r); !errors.Is(err, ErrInvalidRecipe) {
		t.Fatalf("partial field example accepted: %v", err)
	}
}

func TestCompileDictionary(t *testing.T) {
	r := CustomRule{ID: "project_codenames", Category: "PII", Action: ActionEnforce, Recipe: RuleRecipe{
		Kind:       KindDictionary,
		Dictionary: &DictionaryRecipe{Terms: []string{"Blue Falcon", "Project X", "C++ Core", "Blue Falcon"}, WholeWord: true, CaseInsensitive: true},
		EntityType: "equipment_name",
		Stopwords:  []string{"public"},
	}}
	out := compileOK(t, r)
	if got, want := out["pattern"], `(?:Blue[ \t]+Falcon|Project[ \t]+X|C\+\+[ \t]+Core)`; got != want {
		t.Fatalf("pattern = %s, want %s", got, want)
	}
	if out["boundary"] != "word" {
		t.Fatalf("boundary = %v", out["boundary"])
	}
	mustMatch(t, out, "the blue  falcon launch", "blue  falcon")
}

func TestCompileCustomRegex(t *testing.T) {
	r := secretRule("acme_regex", RuleRecipe{
		Kind:        KindCustomRegex,
		CustomRegex: &CustomRegexRecipe{Pattern: `ACME-(?P<secret>[0-9a-f]{32})`, Flags: []string{"IGNORECASE"}, ValueCapture: "$secret"},
		Boundary:    "alnum",
		Examples:    &RecipeExamples{Match: []string{"acme-0123456789abcdef0123456789ABCDEF"}},
	})
	out := compileOK(t, r)
	if out["layout"].(map[string]any)["value"] != "secret" || out["boundary"] != "alnum" {
		t.Fatalf("rule = %#v", out)
	}
	r.Recipe.CustomRegex.ValueCapture = "$2"
	if _, err := CompileRecipe(r); !errors.Is(err, ErrInvalidRecipe) {
		t.Fatalf("missing capture accepted: %v", err)
	}
	r.Recipe.CustomRegex.ValueCapture = ""
	r.Recipe.Boundary = "none"
	out = compileOK(t, r)
	if _, ok := out["boundary"]; ok || out["layout"].(map[string]any)["value"] != "$match" {
		t.Fatalf("rule = %#v", out)
	}
}

func TestCompileRecipeRejects(t *testing.T) {
	base := func() CustomRule {
		return secretRule("acme", RuleRecipe{Kind: KindTokenPrefix, TokenPrefix: &TokenPrefixRecipe{Prefixes: []string{"acme_"}, Charset: CharsetAlnum}})
	}
	if _, err := CompileRecipe(base()); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(r *CustomRule){
		"bad id":             func(r *CustomRule) { r.ID = "Bad ID" },
		"bad category":       func(r *CustomRule) { r.Category = "OTHER" },
		"bad action":         func(r *CustomRule) { r.Action = "block" },
		"bad tag":            func(r *CustomRule) { r.Tags = []string{"Bad"} },
		"multi-line title":   func(r *CustomRule) { r.Title = "a\nb" },
		"unknown kind":       func(r *CustomRule) { r.Recipe.Kind = "magic" },
		"kind without block": func(r *CustomRule) { r.Recipe.Kind = KindKeyValue },
		"two blocks":         func(r *CustomRule) { r.Recipe.Dictionary = &DictionaryRecipe{Terms: []string{"x"}} },
		"no prefixes":        func(r *CustomRule) { r.Recipe.TokenPrefix.Prefixes = nil },
		"blank prefix":       func(r *CustomRule) { r.Recipe.TokenPrefix.Prefixes = []string{" "} },
		"unknown charset":    func(r *CustomRule) { r.Recipe.TokenPrefix.Charset = "emoji" },
		"empty custom":       func(r *CustomRule) { r.Recipe.TokenPrefix.Charset = CharsetCustom },
		"max below min":      func(r *CustomRule) { r.Recipe.TokenPrefix.MinLen, r.Recipe.TokenPrefix.MaxLen = 10, 5 },
		"repeat too large":   func(r *CustomRule) { r.Recipe.TokenPrefix.MinLen = 1001 },
		"unknown boundary":   func(r *CustomRule) { r.Recipe.Boundary = "sideways" },
		"unknown check":      func(r *CustomRule) { r.Recipe.Checks = []string{"astrology"} },
		"parameterized check": func(r *CustomRule) {
			r.Recipe.Checks = []string{string(rules.CheckAssignmentValue)}
		},
		"unknown entity":     func(r *CustomRule) { r.Recipe.EntityType = "unicorn" },
		"pii entity":         func(r *CustomRule) { r.Recipe.EntityType = "email" },
		"pii without entity": func(r *CustomRule) { r.Category = "PII" },
		"entropy too high":   func(r *CustomRule) { r.Recipe.MinEntropy = 9 },
		"relative path":      func(r *CustomRule) { r.Recipe.Scope = &RecipeScope{Paths: []string{"messages"}} },
		"example mismatch":   func(r *CustomRule) { r.Recipe.Examples = &RecipeExamples{Match: []string{"nothing here"}} },
		"bad regex": func(r *CustomRule) {
			r.Recipe.TokenPrefix = nil
			r.Recipe.Kind, r.Recipe.CustomRegex = KindCustomRegex, &CustomRegexRecipe{Pattern: `(unclosed`}
		},
		"lookahead": func(r *CustomRule) {
			r.Recipe.TokenPrefix = nil
			r.Recipe.Kind, r.Recipe.CustomRegex = KindCustomRegex, &CustomRegexRecipe{Pattern: `a(?=b)`}
		},
		"unknown flag": func(r *CustomRule) {
			r.Recipe.TokenPrefix = nil
			r.Recipe.Kind, r.Recipe.CustomRegex = KindCustomRegex, &CustomRegexRecipe{Pattern: `a`, Flags: []string{"DOTALL"}}
		},
		"phrase bad value": func(r *CustomRule) {
			r.Recipe.TokenPrefix = nil
			r.Recipe.Kind, r.Recipe.PhraseValue = KindPhraseValue, &PhraseValueRecipe{Phrases: []string{"pw"}, ValuePattern: `[`}
		},
		"kv custom charset": func(r *CustomRule) {
			r.Recipe.TokenPrefix = nil
			r.Recipe.Kind, r.Recipe.KeyValue = KindKeyValue, &KeyValueRecipe{Keys: []string{"k"}, ValueCharset: CharsetCustom}
		},
		"long field key": func(r *CustomRule) {
			r.Recipe.TokenPrefix = nil
			r.Recipe.Kind, r.Recipe.JSONField = KindJSONField, &JSONFieldRecipe{FieldKeys: []string{strings.Repeat("k", 65)}, ValuePattern: "x"}
		},
	}
	for name, mutate := range cases {
		r := base()
		mutate(&r)
		if _, err := CompileRecipe(r); !errors.Is(err, ErrInvalidRecipe) {
			t.Errorf("%s: got %v, want ErrInvalidRecipe", name, err)
		}
	}
}

func TestCustomLayerYAML(t *testing.T) {
	p := DefaultPolicy()
	p.CustomRules = []CustomRule{secretRule("acme_token", RuleRecipe{Kind: KindTokenPrefix, TokenPrefix: &TokenPrefixRecipe{Prefixes: []string{"acme_"}, Charset: CharsetAlnum}})}
	p.Exceptions = []PolicyException{
		{ID: "fixture", Value: "acme_test", Rules: []string{"acme_token"}, Note: "test fixture", Enabled: true},
		{ID: "off", Pattern: "x+", Enabled: false},
	}
	out, err := CustomLayerYAML(p)
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	if !strings.HasPrefix(text, "version: 4\nrules:\n  - id: acme_token\n    group: acme\n") {
		t.Fatalf("layer:\n%s", text)
	}
	var doc struct {
		Version    int              `yaml:"version"`
		Rules      []map[string]any `yaml:"rules"`
		Exceptions []map[string]any `yaml:"exceptions"`
	}
	if err := yaml.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Rules) != 1 || len(doc.Exceptions) != 1 || doc.Exceptions[0]["value"] != "acme_test" || doc.Exceptions[0]["id"] != nil {
		t.Fatalf("layer:\n%s", text)
	}
	if _, err := rules.DecodeException([]byte("value: acme_test\nrules: [acme_token]\nnote: test fixture\n")); err != nil {
		t.Fatalf("engine exception shape: %v", err)
	}
}

func TestCustomRuleMaskMode(t *testing.T) {
	rec := RuleRecipe{Kind: KindTokenPrefix, TokenPrefix: &TokenPrefixRecipe{Prefixes: []string{"acme_"}, Charset: CharsetAlnum}}
	r := secretRule("acme_token", rec)
	out, err := CompileRecipe(r)
	if err != nil || out["mask"] != nil {
		t.Fatalf("token: %v %v", out["mask"], err)
	}
	r.MaskMode = MaskRedact
	if out, err = CompileRecipe(r); err != nil || out["mask"].(map[string]any)["mode"] != MaskRedact {
		t.Fatalf("redact: %v %v", out["mask"], err)
	}
	engineAccepts(t, out)
	for _, bad := range []string{MaskAlias, "classic"} {
		r.MaskMode = bad
		if _, err := CompileRecipe(r); !errors.Is(err, ErrInvalidRecipe) || !strings.Contains(err.Error(), "mask_mode") {
			t.Errorf("%s: %v", bad, err)
		}
	}
}
