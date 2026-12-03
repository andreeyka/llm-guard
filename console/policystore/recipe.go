package policystore

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/engine/rules"
)

// Recipe kinds of the visual rule builder.
const (
	KindTokenPrefix = "token_prefix"
	KindKeyValue    = "key_value"
	KindPhraseValue = "phrase_value"
	KindJSONField   = "json_field"
	KindDictionary  = "dictionary"
	KindCustomRegex = "custom_regex"
)

// Charsets of token and value recipes.
const (
	CharsetAlnum     = "alnum"
	CharsetHex       = "hex"
	CharsetBase64URL = "base64url"
	CharsetBase64    = "base64"
	CharsetDigits    = "digits"
	CharsetToken     = "token" // any run of characters except whitespace, quotes, ',' and ';'
	CharsetCustom    = "custom"
)

// charsetClasses maps named charsets to RE2 character classes.
var charsetClasses = map[string]string{
	CharsetAlnum:     `[A-Za-z0-9]`,
	CharsetHex:       `[0-9A-Fa-f]`,
	CharsetBase64URL: `[A-Za-z0-9_\-]`,
	CharsetBase64:    `[A-Za-z0-9+/]`,
	CharsetDigits:    `[0-9]`,
	CharsetToken:     "[^\\s\"'`,;]",
}

// DefaultContextDampeners are the context words UseDefaultDampeners adds:
// a match near one of them is treated as an illustration, not a leak.
var DefaultContextDampeners = []string{"example", "sample", "placeholder", "dummy", "fake", "redacted", "пример", "образец"}

// Recipe limits.
const (
	maxRepeat      = 1000 // RE2 repetition limit
	maxListEntries = 256
	maxEntryBytes  = 256
	maxExamples    = 32
	maxTitle       = 120
	maxDescription = 2000
	maxTags        = 16
	maxEntropy     = 8
)

// CustomRule is a rule authored in the visual builder: metadata plus a typed
// recipe, compiled deterministically into an engine rule by CompileRecipe.
type CustomRule struct {
	ID          string   `json:"id" yaml:"id"`
	Group       string   `json:"group,omitempty" yaml:"group,omitempty"`
	Title       string   `json:"title,omitempty" yaml:"title,omitempty"`
	Description string   `json:"description,omitempty" yaml:"description,omitempty"`
	Category    string   `json:"category" yaml:"category"` // "SECRETS" | "PII"
	Action      string   `json:"action" yaml:"action"`     // "enforce" | "observe" | "disabled"
	Tier        string   `json:"tier,omitempty" yaml:"tier,omitempty"`
	Priority    int      `json:"priority,omitempty" yaml:"priority,omitempty"`
	Tags        []string `json:"tags,omitempty" yaml:"tags,omitempty"`
	// MaskMode is how the rule masks when enforced: token (empty, the
	// default) or redact. Custom rules have no alias source.
	MaskMode string     `json:"mask_mode,omitempty" yaml:"mask_mode,omitempty"`
	Recipe   RuleRecipe `json:"recipe" yaml:"recipe"`
}

// RuleRecipe is the typed definition of a custom rule. Exactly the parameter
// block named by Kind is set; the shared controls apply to every kind.
type RuleRecipe struct {
	Kind string `json:"kind" yaml:"kind"`

	TokenPrefix *TokenPrefixRecipe `json:"token_prefix,omitempty" yaml:"token_prefix,omitempty"`
	KeyValue    *KeyValueRecipe    `json:"key_value,omitempty" yaml:"key_value,omitempty"`
	PhraseValue *PhraseValueRecipe `json:"phrase_value,omitempty" yaml:"phrase_value,omitempty"`
	JSONField   *JSONFieldRecipe   `json:"json_field,omitempty" yaml:"json_field,omitempty"`
	Dictionary  *DictionaryRecipe  `json:"dictionary,omitempty" yaml:"dictionary,omitempty"`
	CustomRegex *CustomRegexRecipe `json:"custom_regex,omitempty" yaml:"custom_regex,omitempty"`

	// Boundary overrides the kind's default boundary check; "none" disables it.
	Boundary string `json:"boundary,omitempty" yaml:"boundary,omitempty"`
	// EntityType is the masked type; SECRETS rules default to "secret".
	EntityType          string          `json:"entity_type,omitempty" yaml:"entity_type,omitempty"`
	MinLength           int             `json:"min_length,omitempty" yaml:"min_length,omitempty"`
	MinEntropy          float64         `json:"min_entropy,omitempty" yaml:"min_entropy,omitempty"`
	Keywords            []string        `json:"keywords,omitempty" yaml:"keywords,omitempty"`
	NegativeKeywords    []string        `json:"negative_keywords,omitempty" yaml:"negative_keywords,omitempty"`
	UseDefaultDampeners bool            `json:"use_default_dampeners,omitempty" yaml:"use_default_dampeners,omitempty"`
	ContextDampeners    []string        `json:"context_dampeners,omitempty" yaml:"context_dampeners,omitempty"`
	Allowlist           []string        `json:"allowlist,omitempty" yaml:"allowlist,omitempty"`
	Banlist             []string        `json:"banlist,omitempty" yaml:"banlist,omitempty"`
	Stopwords           []string        `json:"stopwords,omitempty" yaml:"stopwords,omitempty"`
	Checks              []string        `json:"checks,omitempty" yaml:"checks,omitempty"`
	Scope               *RecipeScope    `json:"scope,omitempty" yaml:"scope,omitempty"`
	Examples            *RecipeExamples `json:"examples,omitempty" yaml:"examples,omitempty"`
}

// TokenPrefixRecipe matches a literal prefix followed by a run of charset
// characters, such as "acme_" + 32 alphanumerics.
type TokenPrefixRecipe struct {
	Prefixes      []string `json:"prefixes" yaml:"prefixes"`
	Charset       string   `json:"charset" yaml:"charset"`
	CustomCharset string   `json:"custom_charset,omitempty" yaml:"custom_charset,omitempty"`
	MinLen        int      `json:"min_len,omitempty" yaml:"min_len,omitempty"` // default 16
	MaxLen        int      `json:"max_len,omitempty" yaml:"max_len,omitempty"` // 0 = unbounded
	CaseSensitive bool     `json:"case_sensitive,omitempty" yaml:"case_sensitive,omitempty"`
}

// KeyValueRecipe matches `key<sep>value` assignments and masks the value.
type KeyValueRecipe struct {
	Keys            []string `json:"keys" yaml:"keys"`
	Separators      []string `json:"separators,omitempty" yaml:"separators,omitempty"`       // default ":" and "="
	ValueCharset    string   `json:"value_charset,omitempty" yaml:"value_charset,omitempty"` // default "token"
	MinLen          int      `json:"min_len,omitempty" yaml:"min_len,omitempty"`             // default 8
	MaxLen          int      `json:"max_len,omitempty" yaml:"max_len,omitempty"`             // 0 = unbounded
	AllowQuotes     bool     `json:"allow_quotes,omitempty" yaml:"allow_quotes,omitempty"`
	CaseInsensitive bool     `json:"case_insensitive,omitempty" yaml:"case_insensitive,omitempty"`
}

// PhraseValueRecipe matches a natural-language phrase followed by a value,
// such as "my password is <value>", and masks the value.
type PhraseValueRecipe struct {
	Phrases         []string `json:"phrases" yaml:"phrases"`
	ValuePattern    string   `json:"value_pattern" yaml:"value_pattern"`
	CaseInsensitive bool     `json:"case_insensitive,omitempty" yaml:"case_insensitive,omitempty"`
}

// JSONFieldRecipe matches the whole value of structured fields (JSON members,
// tool arguments) selected by key.
type JSONFieldRecipe struct {
	FieldKeys       []string `json:"field_keys" yaml:"field_keys"`
	ValuePattern    string   `json:"value_pattern" yaml:"value_pattern"`
	CaseInsensitive bool     `json:"case_insensitive,omitempty" yaml:"case_insensitive,omitempty"`
}

// DictionaryRecipe matches any of a list of literal terms.
type DictionaryRecipe struct {
	Terms           []string `json:"terms" yaml:"terms"`
	WholeWord       bool     `json:"whole_word,omitempty" yaml:"whole_word,omitempty"`
	CaseInsensitive bool     `json:"case_insensitive,omitempty" yaml:"case_insensitive,omitempty"`
}

// CustomRegexRecipe is an expert escape hatch: an RE2 pattern with an
// optional value capture ("$1", or a group name such as "secret"; default
// the whole match).
type CustomRegexRecipe struct {
	Pattern      string   `json:"pattern" yaml:"pattern"`
	Flags        []string `json:"flags,omitempty" yaml:"flags,omitempty"` // "IGNORECASE", "MULTILINE"
	ValueCapture string   `json:"value_capture,omitempty" yaml:"value_capture,omitempty"`
}

// RecipeScope limits where a custom rule applies.
type RecipeScope struct {
	Endpoints    []string `json:"endpoints,omitempty" yaml:"endpoints,omitempty"`
	Paths        []string `json:"paths,omitempty" yaml:"paths,omitempty"`
	ExcludePaths []string `json:"exclude_paths,omitempty" yaml:"exclude_paths,omitempty"`
	Immutable    *bool    `json:"immutable,omitempty" yaml:"immutable,omitempty"`
}

// RecipeExamples are texts the rule must match (Match, verified against the
// generated regex here) and must not match (Skip, verified by the engine).
type RecipeExamples struct {
	Match []string `json:"match,omitempty" yaml:"match,omitempty"`
	Skip  []string `json:"skip,omitempty" yaml:"skip,omitempty"`
}

// ErrInvalidRecipe marks every custom rule compilation failure.
var ErrInvalidRecipe = errors.New("invalid custom rule")

var (
	ruleIDPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)
	tierPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	capturePattern = regexp.MustCompile(`^(?:\$[1-9][0-9]?|\$?[A-Za-z_][A-Za-z0-9_]*)$`)
)

// compiled is the pattern half of a compiled recipe.
type compiled struct {
	pattern  string
	flags    []string
	value    string // layout value capture
	boundary string
	field    []string
}

// CompileRecipe compiles a custom rule into a `version: 4` rule object with
// a properly escaped RE2 pattern, flags, boundary, layout, guards, checks,
// scope and examples. The output is deterministic (encoders sort map keys)
// and the generated pattern is verified with regexp.Compile and against the
// rule's Match examples.
func CompileRecipe(r CustomRule) (map[string]any, error) {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w %q: %s", ErrInvalidRecipe, r.ID, fmt.Sprintf(format, args...))
	}
	if err := validateRuleMeta(r); err != nil {
		return nil, bad("%v", err)
	}
	rec := r.Recipe
	c, err := compilePattern(rec)
	if err != nil {
		return nil, bad("%v", err)
	}
	re, err := regexp.Compile(flagPrefix(c.flags) + c.pattern)
	if err != nil {
		return nil, bad("generated pattern does not compile: %v", err)
	}
	if err := checkCapture(re, c.value); err != nil {
		return nil, bad("%v", err)
	}
	if rec.Boundary != "" {
		c.boundary = rec.Boundary
		if c.boundary == "none" {
			c.boundary = ""
		}
	}
	if c.boundary != "" && rules.Boundary(c.boundary).Description() == "" {
		return nil, bad("boundary %q is unknown", c.boundary)
	}
	entity := rec.EntityType
	if entity == "" && r.Category == string(rules.CategorySecrets) {
		entity = "secret"
	}
	et := rules.EntityType(entity)
	if entity == "" || et.Validate() != nil {
		return nil, bad("entity_type %q is unknown", entity)
	}
	if string(et.Category()) != r.Category {
		return nil, bad("entity_type %q belongs to %s, not %s", entity, et.Category(), r.Category)
	}

	out := map[string]any{
		"id":       r.ID,
		"category": r.Category,
		"action":   r.Action,
		"pattern":  c.pattern,
		"layout": map[string]any{
			"value": c.value,
			"parts": []any{map[string]any{"hide": map[string]any{"capture": "$value", "type": entity}}},
		},
	}
	setString(out, "group", r.Group)
	setString(out, "title", r.Title)
	setString(out, "description", r.Description)
	setString(out, "tier", r.Tier)
	setString(out, "boundary", c.boundary)
	if r.Priority != 0 {
		out["priority"] = r.Priority
	}
	if len(r.Tags) > 0 {
		out["tags"] = slices.Clone(r.Tags)
	}
	switch r.MaskMode {
	case "", MaskToken:
	case MaskRedact:
		out["mask"] = map[string]any{"mode": MaskRedact}
	case MaskAlias:
		return nil, bad("mask_mode alias needs an alias source, and custom rules have none")
	default:
		return nil, bad("mask_mode %q is not token or redact", r.MaskMode)
	}
	if len(c.flags) > 0 {
		out["flags"] = c.flags
	}
	if len(c.field) > 0 {
		out["field"] = map[string]any{"keys": c.field}
	}

	if rec.MinLength < 0 || rec.MinLength > 4096 {
		return nil, bad("min_length must be between 0 and 4096")
	}
	if rec.MinLength > 0 {
		out["min_length"] = rec.MinLength
	}
	if rec.MinEntropy < 0 || rec.MinEntropy > maxEntropy || math.IsNaN(rec.MinEntropy) {
		return nil, bad("min_entropy must be between 0 and %d", maxEntropy)
	}
	if rec.MinEntropy > 0 {
		out["min_entropy"] = rec.MinEntropy
	}
	lists := []struct {
		key    string
		values []string
	}{
		{"keywords", rec.Keywords}, {"negative_keywords", rec.NegativeKeywords},
		{"allowlist", rec.Allowlist}, {"banlist", rec.Banlist}, {"stopwords", rec.Stopwords},
	}
	dampeners := slices.Clone(rec.ContextDampeners)
	if rec.UseDefaultDampeners {
		dampeners = append(dampeners, DefaultContextDampeners...)
	}
	lists = append(lists, struct {
		key    string
		values []string
	}{"context_dampeners", dedupe(dampeners)})
	for _, l := range lists {
		if err := checkList(l.key, l.values, false); err != nil {
			return nil, bad("%v", err)
		}
		if len(l.values) == 0 {
			continue
		}
		if l.key == "keywords" {
			kws := make([]any, 0, len(l.values))
			for _, k := range dedupe(l.values) {
				kws = append(kws, map[string]any{"value": k, "boundary": string(rules.KeywordBoth)})
			}
			out["keywords"] = kws
			continue
		}
		out[l.key] = dedupe(l.values)
	}
	if len(rec.Checks) > 0 {
		for i, id := range rec.Checks {
			if id == string(rules.CheckAssignmentValue) || rules.CheckID(id).Description() == "" {
				return nil, bad("checks[%d] %q is not a known parameterless check", i, id)
			}
		}
		out["checks"] = dedupe(rec.Checks)
	}
	if s := rec.Scope; s != nil {
		scope := map[string]any{}
		for _, l := range []struct {
			key    string
			values []string
			path   bool
		}{{"endpoints", s.Endpoints, false}, {"paths", s.Paths, true}, {"exclude_paths", s.ExcludePaths, true}} {
			if err := checkList("scope."+l.key, l.values, false); err != nil {
				return nil, bad("%v", err)
			}
			for i, v := range l.values {
				if l.path && !strings.HasPrefix(v, "/") {
					return nil, bad("scope.%s[%d] must start with /", l.key, i)
				}
			}
			if len(l.values) > 0 {
				scope[l.key] = slices.Clone(l.values)
			}
		}
		if s.Immutable != nil {
			scope["immutable"] = *s.Immutable
		}
		if len(scope) > 0 {
			out["scope"] = scope
		}
	}
	if e := rec.Examples; e != nil && len(e.Match)+len(e.Skip) > 0 {
		if len(e.Match)+len(e.Skip) > maxExamples {
			return nil, bad("at most %d examples are allowed", maxExamples)
		}
		examples := map[string]any{}
		for i, text := range e.Match {
			if text == "" || !utf8.ValidString(text) {
				return nil, bad("examples.match[%d] is empty or not UTF-8", i)
			}
			// Field rules match a whole field value; text rules anywhere.
			matched := re.MatchString(text)
			if len(c.field) > 0 {
				loc := re.FindStringIndex(text)
				matched = loc != nil && loc[0] == 0 && loc[1] == len(text)
			}
			if !matched {
				return nil, bad("examples.match[%d] %q does not match the generated pattern %s", i, text, c.pattern)
			}
		}
		for i, text := range e.Skip {
			if text == "" || !utf8.ValidString(text) {
				return nil, bad("examples.skip[%d] is empty or not UTF-8", i)
			}
		}
		if len(e.Match) > 0 {
			examples["match"] = slices.Clone(e.Match)
		}
		if len(e.Skip) > 0 {
			examples["skip"] = slices.Clone(e.Skip)
		}
		out["examples"] = examples
	}
	return out, nil
}

func setString(m map[string]any, key, value string) {
	if value != "" {
		m[key] = value
	}
}

func validateRuleMeta(r CustomRule) error {
	switch {
	case !ruleIDPattern.MatchString(r.ID):
		return fmt.Errorf("id must match %s", ruleIDPattern)
	case r.Group != "" && !ruleIDPattern.MatchString(r.Group):
		return fmt.Errorf("group must match %s", ruleIDPattern)
	case r.Category != string(rules.CategorySecrets) && r.Category != string(rules.CategoryPII):
		return fmt.Errorf("category %q is not SECRETS or PII", r.Category)
	case !ValidAction(r.Action):
		return fmt.Errorf("action %q is not enforce, observe or disabled", r.Action)
	case r.Tier != "" && !tierPattern.MatchString(r.Tier):
		return fmt.Errorf("tier must match %s", tierPattern)
	case strings.ContainsAny(r.Title, "\r\n") || utf8.RuneCountInString(r.Title) > maxTitle || !utf8.ValidString(r.Title):
		return fmt.Errorf("title must be one line of at most %d characters", maxTitle)
	case utf8.RuneCountInString(r.Description) > maxDescription || !utf8.ValidString(r.Description):
		return fmt.Errorf("description is longer than %d characters", maxDescription)
	case len(r.Tags) > maxTags:
		return fmt.Errorf("at most %d tags are allowed", maxTags)
	}
	seen := map[string]bool{}
	for i, tag := range r.Tags {
		if !validTag(tag) || seen[tag] {
			return fmt.Errorf("tags[%d] %q is invalid or duplicated", i, tag)
		}
		seen[tag] = true
	}
	return nil
}

func validTag(t string) bool {
	if t == "" || len(t) > 32 {
		return false
	}
	for i, c := range t {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || i > 0 && (c == '-' || c == '_')) {
			return false
		}
	}
	return true
}

// compilePattern builds the pattern of the recipe's kind.
func compilePattern(rec RuleRecipe) (compiled, error) {
	set := 0
	for _, p := range []bool{rec.TokenPrefix != nil, rec.KeyValue != nil, rec.PhraseValue != nil, rec.JSONField != nil, rec.Dictionary != nil, rec.CustomRegex != nil} {
		if p {
			set++
		}
	}
	if set != 1 {
		return compiled{}, fmt.Errorf("exactly one recipe parameter block must be set, got %d", set)
	}
	switch rec.Kind {
	case KindTokenPrefix:
		if rec.TokenPrefix == nil {
			return compiled{}, errors.New("token_prefix parameters are missing")
		}
		return compileTokenPrefix(*rec.TokenPrefix)
	case KindKeyValue:
		if rec.KeyValue == nil {
			return compiled{}, errors.New("key_value parameters are missing")
		}
		return compileKeyValue(*rec.KeyValue)
	case KindPhraseValue:
		if rec.PhraseValue == nil {
			return compiled{}, errors.New("phrase_value parameters are missing")
		}
		return compilePhraseValue(*rec.PhraseValue)
	case KindJSONField:
		if rec.JSONField == nil {
			return compiled{}, errors.New("json_field parameters are missing")
		}
		return compileJSONField(*rec.JSONField)
	case KindDictionary:
		if rec.Dictionary == nil {
			return compiled{}, errors.New("dictionary parameters are missing")
		}
		return compileDictionary(*rec.Dictionary)
	case KindCustomRegex:
		if rec.CustomRegex == nil {
			return compiled{}, errors.New("custom_regex parameters are missing")
		}
		return compileCustomRegex(*rec.CustomRegex)
	default:
		return compiled{}, fmt.Errorf("kind %q is unknown", rec.Kind)
	}
}

func compileTokenPrefix(p TokenPrefixRecipe) (compiled, error) {
	if err := checkList("prefixes", p.Prefixes, true); err != nil {
		return compiled{}, err
	}
	class, err := charsetClass(p.Charset, p.CustomCharset, true)
	if err != nil {
		return compiled{}, err
	}
	rep, err := repeat(p.MinLen, p.MaxLen, 16)
	if err != nil {
		return compiled{}, err
	}
	prefix := alternation(p.Prefixes, regexp.QuoteMeta)
	if !p.CaseSensitive {
		prefix = "(?i:" + prefix + ")"
	} else {
		prefix = "(?:" + prefix + ")"
	}
	return compiled{pattern: prefix + class + rep, value: "$match", boundary: "word"}, nil
}

func compileKeyValue(p KeyValueRecipe) (compiled, error) {
	if err := checkList("keys", p.Keys, true); err != nil {
		return compiled{}, err
	}
	seps := p.Separators
	if len(seps) == 0 {
		seps = []string{":", "="}
	}
	if err := checkList("separators", seps, true); err != nil {
		return compiled{}, err
	}
	charset := cmp.Or(p.ValueCharset, CharsetToken)
	class, err := charsetClass(charset, "", false)
	if err != nil {
		return compiled{}, err
	}
	rep, err := repeat(p.MinLen, p.MaxLen, 8)
	if err != nil {
		return compiled{}, err
	}
	key := alternation(p.Keys, phraseRegex)
	if p.CaseInsensitive {
		key = "(?i:" + key + ")"
	} else {
		key = "(?:" + key + ")"
	}
	quote := ""
	if p.AllowQuotes {
		quote = `["']?`
	}
	pattern := key + `[ \t]*(?:` + alternation(seps, regexp.QuoteMeta) + `)[ \t]*` + quote + "(" + class + rep + ")" + quote
	return compiled{pattern: pattern, value: "$1", boundary: "word"}, nil
}

func compilePhraseValue(p PhraseValueRecipe) (compiled, error) {
	if err := checkList("phrases", p.Phrases, true); err != nil {
		return compiled{}, err
	}
	value, err := userPattern("value_pattern", p.ValuePattern)
	if err != nil {
		return compiled{}, err
	}
	phrase := alternation(p.Phrases, phraseRegex)
	if p.CaseInsensitive {
		phrase = "(?i:" + phrase + ")"
	} else {
		phrase = "(?:" + phrase + ")"
	}
	return compiled{pattern: phrase + `[ \t]*[:=—-]?[ \t]*(` + value + ")", value: "$1", boundary: "word"}, nil
}

func compileJSONField(p JSONFieldRecipe) (compiled, error) {
	if err := checkList("field_keys", p.FieldKeys, true); err != nil {
		return compiled{}, err
	}
	for i, k := range p.FieldKeys {
		if len(k) > 64 {
			return compiled{}, fmt.Errorf("field_keys[%d] is longer than 64 bytes", i)
		}
	}
	value, err := userPattern("value_pattern", p.ValuePattern)
	if err != nil {
		return compiled{}, err
	}
	c := compiled{pattern: value, value: "$match", field: dedupe(p.FieldKeys)}
	if p.CaseInsensitive {
		c.flags = []string{string(rules.RegexFlagIgnoreCase)}
	}
	return c, nil
}

func compileDictionary(p DictionaryRecipe) (compiled, error) {
	if err := checkList("terms", p.Terms, true); err != nil {
		return compiled{}, err
	}
	c := compiled{pattern: "(?:" + alternation(p.Terms, phraseRegex) + ")", value: "$match"}
	if p.WholeWord {
		c.boundary = "word"
	}
	if p.CaseInsensitive {
		c.flags = []string{string(rules.RegexFlagIgnoreCase)}
	}
	return c, nil
}

func compileCustomRegex(p CustomRegexRecipe) (compiled, error) {
	pattern, err := userPattern("pattern", p.Pattern)
	if err != nil {
		return compiled{}, err
	}
	flags := dedupe(p.Flags)
	for i, f := range flags {
		if rules.RegexFlag(f).Description() == "" {
			return compiled{}, fmt.Errorf("flags[%d] %q is unknown", i, f)
		}
	}
	value := cmp.Or(p.ValueCapture, "$match")
	if value != "$match" && !capturePattern.MatchString(value) {
		return compiled{}, fmt.Errorf("value_capture %q must be $match, $N or a group name", value)
	}
	if _, err := strconv.Atoi(strings.TrimPrefix(value, "$")); err != nil && value != "$match" {
		value = strings.TrimPrefix(value, "$") // the engine names groups without "$"
	}
	return compiled{pattern: pattern, flags: flags, value: value}, nil
}

// userPattern validates a user-supplied RE2 fragment.
func userPattern(name, p string) (string, error) {
	if strings.TrimSpace(p) == "" {
		return "", fmt.Errorf("%s is required", name)
	}
	if len(p) > 4096 || !utf8.ValidString(p) {
		return "", fmt.Errorf("%s is longer than 4096 bytes or not UTF-8", name)
	}
	if _, err := regexp.Compile(p); err != nil {
		return "", fmt.Errorf("%s: %v", name, err)
	}
	return p, nil
}

// checkCapture verifies that a layout value capture exists in re.
func checkCapture(re *regexp.Regexp, capture string) error {
	if capture == "$match" {
		return nil
	}
	name := strings.TrimPrefix(capture, "$")
	if n, err := strconv.Atoi(name); err == nil && name != capture {
		if n > re.NumSubexp() {
			return fmt.Errorf("value capture %s does not exist (pattern has %d groups)", capture, re.NumSubexp())
		}
		return nil
	}
	if re.SubexpIndex(name) < 0 {
		return fmt.Errorf("value capture %s names no group of the pattern", capture)
	}
	return nil
}

// flagPrefix turns engine flags into an inline RE2 flag group for checks.
func flagPrefix(flags []string) string {
	var f string
	for _, flag := range flags {
		switch flag {
		case string(rules.RegexFlagIgnoreCase):
			f += "i"
		case string(rules.RegexFlagMultiline):
			f += "m"
		}
	}
	if f == "" {
		return ""
	}
	return "(?" + f + ")"
}

// charsetClass returns the RE2 class of a named or custom charset.
func charsetClass(name, custom string, allowCustom bool) (string, error) {
	if name == CharsetCustom {
		if !allowCustom {
			return "", errors.New("custom charsets are only available for token prefixes")
		}
		return customClass(custom)
	}
	if custom != "" {
		return "", errors.New("custom_charset requires charset \"custom\"")
	}
	class, ok := charsetClasses[name]
	if !ok || (name == CharsetToken && allowCustom) {
		return "", fmt.Errorf("charset %q is unknown", name)
	}
	return class, nil
}

// customClass builds an escaped character class from a set of characters.
func customClass(chars string) (string, error) {
	if chars == "" || !utf8.ValidString(chars) || utf8.RuneCountInString(chars) > 256 {
		return "", errors.New("custom_charset must be 1 to 256 UTF-8 characters")
	}
	runes := []rune(chars)
	slices.Sort(runes)
	runes = slices.Compact(runes)
	var b strings.Builder
	b.WriteByte('[')
	for _, r := range runes {
		switch {
		case unicode.IsControl(r) || unicode.IsSpace(r):
			return "", fmt.Errorf("custom_charset contains whitespace or control character %U", r)
		case strings.ContainsRune(`\]^-[`, r):
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte(']')
	return b.String(), nil
}

// repeat renders a {min,max} quantifier with a default minimum.
func repeat(minLen, maxLen, defaultMin int) (string, error) {
	if minLen == 0 {
		minLen = defaultMin
	}
	switch {
	case minLen < 1 || minLen > maxRepeat:
		return "", fmt.Errorf("min_len must be between 1 and %d", maxRepeat)
	case maxLen < 0 || maxLen > maxRepeat:
		return "", fmt.Errorf("max_len must be between 0 (unbounded) and %d", maxRepeat)
	case maxLen != 0 && maxLen < minLen:
		return "", errors.New("max_len is smaller than min_len")
	case maxLen == 0:
		return fmt.Sprintf("{%d,}", minLen), nil
	case maxLen == minLen:
		return fmt.Sprintf("{%d}", minLen), nil
	}
	return fmt.Sprintf("{%d,%d}", minLen, maxLen), nil
}

// phraseRegex escapes a literal phrase, letting any run of spaces or tabs
// separate its words.
func phraseRegex(s string) string {
	words := strings.Fields(s)
	for i, w := range words {
		words[i] = regexp.QuoteMeta(w)
	}
	return strings.Join(words, `[ \t]+`)
}

// alternation renders deduplicated literals, longest first so RE2's
// leftmost-first semantics prefer the most specific entry.
func alternation(items []string, escape func(string) string) string {
	list := dedupe(items)
	slices.SortStableFunc(list, func(a, b string) int {
		return cmp.Or(cmp.Compare(len(b), len(a)), strings.Compare(a, b))
	})
	parts := make([]string, len(list))
	for i, s := range list {
		parts[i] = escape(s)
	}
	return strings.Join(parts, "|")
}

// checkList validates a list of non-blank single-line strings.
func checkList(name string, values []string, required bool) error {
	if required && len(values) == 0 {
		return fmt.Errorf("%s needs at least one entry", name)
	}
	if len(values) > maxListEntries {
		return fmt.Errorf("%s has more than %d entries", name, maxListEntries)
	}
	for i, v := range values {
		if strings.TrimSpace(v) == "" || len(v) > maxEntryBytes || !utf8.ValidString(v) || strings.ContainsAny(v, "\r\n") {
			return fmt.Errorf("%s[%d] must be a non-blank line of at most %d bytes", name, i, maxEntryBytes)
		}
	}
	return nil
}

// dedupe returns values without repeats, keeping first occurrences.
func dedupe(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, v := range values {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
