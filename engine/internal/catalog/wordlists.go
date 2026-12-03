package catalog

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// Wordlists are named lists of words. A rule names one in its
// context_dampeners, negative_keywords, banlist or stopwords as "$name"; the
// catalog replaces the reference with the words when it loads. A later layer
// may define more lists or redefine one: every rule that refers to it, in
// any layer, then reads the new words.
const wordlistPrefix = "$"

// WordlistRef returns the list name of a "$name" entry.
func WordlistRef(entry string) (string, bool) {
	name, ok := strings.CutPrefix(entry, wordlistPrefix)
	return name, ok && validGroup(name)
}

func validateWordlists(lists map[string][]string) error {
	for _, name := range slices.Sorted(maps.Keys(lists)) {
		if !validGroup(name) {
			return &ConfigError{Kind: ConfigErrorInvalidYAML, Field: "wordlists." + name, Detail: "a wordlist name is [a-z0-9_-]{1,64}"}
		}
		for i, word := range lists[name] {
			if strings.TrimSpace(word) == "" || !utf8.ValidString(word) {
				return &ConfigError{Kind: ConfigErrorInvalidYAML, Field: fmt.Sprintf("wordlists.%s[%d]", name, i)}
			}
			if _, ref := WordlistRef(word); ref {
				return &ConfigError{Kind: ConfigErrorInvalidYAML, Field: fmt.Sprintf("wordlists.%s[%d]", name, i), Detail: "a wordlist cannot refer to another wordlist"}
			}
		}
	}
	return nil
}

// wordlistFields are the rule lists that may refer to a wordlist.
func wordlistFields(r *Rule) []struct {
	name string
	list *[]string
} {
	return []struct {
		name string
		list *[]string
	}{
		{"context_dampeners", &r.ContextDampeners}, {"negative_keywords", &r.NegativeKeywords},
		{"banlist", &r.Banlist}, {"stopwords", &r.Stopwords}, {"allowlist", &r.Allowlist},
	}
}

// HasWordlistRefs reports whether a rule refers to a wordlist.
func (r Rule) HasWordlistRefs() bool {
	for _, f := range wordlistFields(&r) {
		if slices.ContainsFunc(*f.list, func(e string) bool { _, ok := WordlistRef(e); return ok }) {
			return true
		}
	}
	return false
}

// ExpandWordlists replaces each "$name" entry of a rule with the words of the
// list. A reference to a list that is not defined is a ConfigError.
func ExpandWordlists(r Rule, lists map[string][]string) (Rule, error) {
	if !r.HasWordlistRefs() {
		return r, nil
	}
	for _, f := range wordlistFields(&r) {
		var out []string
		for i, entry := range *f.list {
			name, ok := WordlistRef(entry)
			if !ok {
				out = append(out, entry)
				continue
			}
			words, found := lists[name]
			if !found {
				return Rule{}, &ConfigError{Kind: ConfigErrorUnknownWordlist, RuleID: r.ID, Field: fmt.Sprintf("%s[%d]", f.name, i),
					Detail: "no wordlist named " + name}
			}
			out = append(out, words...)
		}
		*f.list = out
	}
	return r, nil
}

// setRule stores the source of a rule and its expansion.
func (c *Catalog) setRule(at int, raw Rule) (int, error) {
	expanded, err := ExpandWordlists(raw, c.Wordlists)
	if err != nil {
		return at, err
	}
	if expanded, err = resolveDatasets(expanded, c.Datasets); err != nil {
		return at, err
	}
	if raw.HasWordlistRefs() {
		if c.unexpanded == nil {
			c.unexpanded = map[domain.RuleID]Rule{}
		}
		c.unexpanded[raw.ID] = raw
	} else {
		delete(c.unexpanded, raw.ID)
	}
	if at >= 0 {
		c.Rules[at] = expanded
		return at, nil
	}
	c.Rules = append(c.Rules, expanded)
	return len(c.Rules) - 1, nil
}

// source returns a rule as its layer wrote it, before wordlist expansion.
func (c *Catalog) source(at int) Rule {
	if raw, ok := c.unexpanded[c.Rules[at].ID]; ok {
		return raw
	}
	return c.Rules[at]
}

// defineWordlists adds or redefines lists and expands again every rule that
// refers to one of them.
func (c *Catalog) defineWordlists(lists map[string][]string) error {
	if len(lists) == 0 {
		return nil
	}
	if err := validateWordlists(lists); err != nil {
		return err
	}
	merged := maps.Clone(c.Wordlists)
	if merged == nil {
		merged = map[string][]string{}
	}
	for name, words := range lists {
		merged[name] = slices.Clone(words)
	}
	c.Wordlists = merged
	for i := range c.Rules {
		if raw, ok := c.unexpanded[c.Rules[i].ID]; ok {
			if _, err := c.setRule(i, raw); err != nil {
				return err
			}
		}
	}
	return nil
}
