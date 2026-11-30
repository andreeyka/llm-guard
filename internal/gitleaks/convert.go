package gitleaks

import (
	"fmt"
	"maps"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/andreeyka/llm-guard/engine/catalog"
	"github.com/andreeyka/llm-guard/engine/detect"
	"github.com/andreeyka/llm-guard/engine/domain"

	"gopkg.in/yaml.v3"
)

type Result struct {
	Layer                 []byte
	Converted, Overridden int
	Present               []string
	Skipped               map[string][]string
	Warnings              []string
}

func (r Result) Summary() string {
	count := 0
	for _, ids := range r.Skipped {
		count += len(ids)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Преобразовано: %d; уже в каталоге: %d (пропущено: %d, переопределено: %d); пропущено по другим причинам: %d.\n", r.Converted, len(r.Present)+r.Overridden, len(r.Present), r.Overridden, count)
	if len(r.Present) > 0 {
		fmt.Fprintf(&b, "Уже в каталоге: %s\n", strings.Join(r.Present, ", "))
	}
	for _, reason := range slices.Sorted(maps.Keys(r.Skipped)) {
		fmt.Fprintf(&b, "%s: %s\n", reason, strings.Join(r.Skipped[reason], ", "))
	}
	for _, warning := range r.Warnings {
		fmt.Fprintln(&b, warning)
	}
	return b.String()
}

var camelBoundary = regexp.MustCompile("([a-z0-9])([A-Z])")
var acronymBoundary = regexp.MustCompile("([A-Z])([A-Z][a-z])")
var separators = regexp.MustCompile("[^a-z0-9]+")
var tagSeparators = regexp.MustCompile("[^a-z0-9_-]+")

func snakeCase(id string) string {
	id = acronymBoundary.ReplaceAllString(id, "${1}_${2}")
	id = camelBoundary.ReplaceAllString(id, "${1}_${2}")
	return strings.Trim(separators.ReplaceAllString(strings.ToLower(id), "_"), "_")
}

// A match-target exclusion can use the value when its group spans the regex.
// Outside that group only zero-width assertions may occur.
func spansMatch(re *syntax.Regexp, group int) bool {
	switch re.Op {
	case syntax.OpCapture:
		return re.Cap == group || spansMatch(re.Sub[0], group)
	case syntax.OpConcat:
		var consuming *syntax.Regexp
		for _, sub := range re.Sub {
			switch sub.Op {
			case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
				continue
			}
			if consuming != nil {
				return false
			}
			consuming = sub
		}
		return consuming != nil && spansMatch(consuming, group)
	}
	return false
}

func mapRule(s sourceRule, id domain.RuleID, action domain.RuleAction, global []allowlist) (catalog.Rule, error) {
	r := catalog.Rule{ID: id, Category: domain.CategorySecrets, Action: action, Pattern: s.Regex, MinEntropy: s.Entropy, Tags: []string{"gitleaks"}}
	if s.Path != "" {
		return r, fmt.Errorf("ограничение path")
	}
	re, err := syntax.Parse(s.Regex, syntax.Perl)
	if err != nil {
		return r, fmt.Errorf("pattern: %w", err)
	}
	groups := re.MaxCap()
	if s.SecretGroup < 0 || s.SecretGroup > groups {
		return r, fmt.Errorf("secretGroup вне диапазона")
	}
	r.Layout.Value = catalog.CaptureMatch
	group := func(i int) catalog.Capture { return catalog.Capture(fmt.Sprintf("$%d", i)) }
	if s.SecretGroup > 0 {
		r.Layout.Value = group(s.SecretGroup)
	} else if groups > 0 {
		r.Layout.Value = group(1)
		for i := 2; i <= groups; i++ {
			r.Layout.FallbackValues = append(r.Layout.FallbackValues, group(i))
		}
		r.Layout.FallbackValues = append(r.Layout.FallbackValues, catalog.CaptureMatch)
	}
	r.Layout.Parts = []catalog.LayoutPart{{Hide: &catalog.Hide{Capture: catalog.CaptureValue, Type: "secret"}}}
	title := []rune(strings.Join(strings.Fields(s.Description), " "))
	r.Title = string(title[:min(120, len(title))])
	if r.Title != s.Description {
		r.Description = s.Description
	}
	for _, tag := range s.Tags {
		tag = strings.Trim(tagSeparators.ReplaceAllString(strings.ToLower(tag), "-"), "-_")
		tag = tag[:min(32, len(tag))]
		if tag == "" {
			return r, fmt.Errorf("пустой тег после нормализации")
		}
		if !slices.Contains(r.Tags, tag) {
			r.Tags = append(r.Tags, tag)
		}
	}
	for _, k := range s.Keywords {
		r.Keywords = append(r.Keywords, catalog.Keyword{Value: k, Boundary: "none"})
	}
	for _, list := range slices.Concat(global, s.Lists) {
		switch {
		case len(list.Paths) > 0:
			return r, fmt.Errorf("исключение по paths")
		case list.Condition != "" && !strings.EqualFold(list.Condition, "OR"):
			return r, fmt.Errorf("condition %q", list.Condition)
		case list.RegexTarget != "" && !strings.EqualFold(list.RegexTarget, "secret") && !strings.EqualFold(list.RegexTarget, "match"):
			return r, fmt.Errorf("regexTarget %q", list.RegexTarget)
		case strings.EqualFold(list.RegexTarget, "match") && len(list.Regexes) > 0 && r.Layout.Value != catalog.CaptureMatch:
			if !spansMatch(re, max(1, s.SecretGroup)) {
				return r, fmt.Errorf("regexTarget match отличается от выбранной группы")
			}
		}
		for _, expr := range list.Regexes {
			if _, err := regexp.Compile(expr); err != nil {
				return r, fmt.Errorf("allowlist: %w", err)
			}
		}
		r.Allowlist = append(r.Allowlist, list.Regexes...)
		r.Stopwords = append(r.Stopwords, list.Stopwords...)
	}
	// Disabled rules normally bypass the detector compiler until enabled.
	active := r
	active.Action = domain.Enforce
	_, err = detect.New(catalog.Catalog{Rules: []catalog.Rule{active}})
	return r, err
}

// reportText keeps input-derived diagnostics on one printable YAML comment line.
func reportText(s string) string {
	if strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return strconv.Quote(s)
	}
	return s
}

func Convert(data []byte, base catalog.Catalog, prefix string, action domain.RuleAction, existing string) (Result, error) {
	result := Result{Skipped: map[string][]string{}}
	c, err := parse(data)
	if err != nil {
		return result, err
	}
	global := c.Lists
	for i := range global {
		if len(global[i].Paths) > 0 && (global[i].Condition == "" || strings.EqualFold(global[i].Condition, "OR")) {
			result.Warnings = append(result.Warnings, fmt.Sprintf("Общий список исключений %d: пропущено условие paths (проверяется только текст).", i+1))
			global[i].Paths = nil
		}
	}
	var layer struct {
		Version int          `yaml:"version"`
		Rules   []*yaml.Node `yaml:"rules"`
	}
	layer.Version = 2
	seen := map[domain.RuleID]bool{}
	for _, s := range c.Rules {
		name := snakeCase(s.ID)
		id := domain.RuleID(prefix + name)
		at := base.Index(id)
		reason := s.Unsupported
		if c.Unsupported != "" {
			reason = c.Unsupported
		}
		switch {
		case name == "":
			reason = "пустой id"
		case seen[id]:
			reason = "повтор id после нормализации"
		case at >= 0 && existing == "skip":
			result.Present = append(result.Present, reportText(string(id)))
			continue
		}
		if reason != "" {
			result.Skipped[reason] = append(result.Skipped[reason], fmt.Sprintf("%q", s.ID))
			continue
		}
		r, err := mapRule(s, id, action, global)
		if err != nil {
			reason := reportText(err.Error())
			result.Skipped[reason] = append(result.Skipped[reason], reportText(string(id)))
			continue
		}
		node := new(yaml.Node)
		if at >= 0 {
			old := base.Rules[at]
			if existing == "override" {
				r.Action = old.Action
			}
			diff, err := catalog.Diff(old, r)
			if err != nil {
				return result, err
			}
			if len(diff.Content) == 0 {
				result.Present = append(result.Present, reportText(string(id)))
				continue
			}
			if err := node.Encode(struct {
				ID       domain.RuleID `yaml:"id"`
				Override bool          `yaml:"override"`
			}{id, true}); err != nil {
				return result, err
			}
			node.Content = append(node.Content, diff.Content...)
			result.Overridden++
		} else if err := node.Encode(r); err != nil {
			return result, err
		}
		seen[id] = true
		layer.Rules = append(layer.Rules, node)
		result.Converted++
	}
	result.Layer, err = yaml.Marshal(layer)
	return result, err
}
