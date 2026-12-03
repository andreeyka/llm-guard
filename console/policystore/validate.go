package policystore

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/console/ruleset"
	"github.com/andreeyka/llm-guard/engine/rules"
)

// ErrInvalidPolicy marks every policy validation failure.
var ErrInvalidPolicy = errors.New("invalid runtime policy")

var (
	slugPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)
	overridePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,127}$`)
)

// ValidAction reports whether a is enforce, observe or disabled.
func ValidAction(a string) bool {
	return a == ActionEnforce || a == ActionObserve || a == ActionDisabled
}

// ValidMaskMode reports whether m is token, alias or redact.
func ValidMaskMode(m string) bool { return m == MaskToken || m == MaskAlias || m == MaskRedact }

// ValidTelemetry reports whether v is mask, drop or block.
func ValidTelemetry(v string) bool {
	return v == TelemetryMask || v == TelemetryDrop || v == TelemetryBlock
}

// Validate checks the whole policy: schema version, enums, unique IDs,
// overrides, regexes, compiled custom rules and rule-set subscriptions.
func Validate(p RuntimePolicy) error {
	var errs []error
	bad := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf("%s", fmt.Sprintf(format, args...)))
	}
	if p.SchemaVersion != SchemaVersion {
		bad("schema_version %d is not supported (want %d)", p.SchemaVersion, SchemaVersion)
	}
	validateSecurity("security", p.Security, bad)

	validateOverrideMap("group_overrides", p.GroupOverrides, true, ValidAction, "enforce, observe or disabled", bad)
	validateOverrideMap("rule_overrides", p.RuleOverrides, false, ValidAction, "enforce, observe or disabled", bad)
	validateOverrideMap("group_masks", p.GroupMasks, true, ValidMaskMode, "token, alias or redact", bad)
	validateOverrideMap("rule_masks", p.RuleMasks, false, ValidMaskMode, "token, alias or redact", bad)

	ruleIDs := map[string]bool{}
	for i, r := range p.CustomRules {
		if ruleIDs[r.ID] {
			bad("custom_rules[%d].id %q is duplicated", i, r.ID)
		}
		ruleIDs[r.ID] = true
		if _, err := CompileRecipe(r); err != nil {
			bad("custom_rules[%d]: %v", i, err)
		}
	}

	exceptions := map[string]bool{}
	for i, e := range p.Exceptions {
		at := fmt.Sprintf("exceptions[%d]", i)
		switch {
		case !slugPattern.MatchString(e.ID):
			bad("%s.id %q must match %s", at, e.ID, slugPattern)
		case exceptions[e.ID]:
			bad("%s.id %q is duplicated", at, e.ID)
		}
		exceptions[e.ID] = true
		if (e.Value == "") == (e.Pattern == "") {
			bad("%s: exactly one of value or pattern is required", at)
		}
		if e.Value != "" && (strings.TrimSpace(e.Value) == "" || !utf8.ValidString(e.Value)) {
			bad("%s.value is blank or not UTF-8", at)
		}
		if e.Pattern != "" {
			if _, err := regexp.Compile(e.Pattern); err != nil {
				bad("%s.pattern: %v", at, err)
			}
		}
		for j, t := range e.Types {
			if rules.EntityType(t).Validate() != nil {
				bad("%s.types[%d] %q is unknown", at, j, t)
			}
		}
		for _, l := range []struct {
			name   string
			values []string
		}{{"rules", e.Rules}, {"endpoints", e.Endpoints}, {"paths", e.Paths}} {
			if err := checkList(at+"."+l.name, l.values, false); err != nil {
				bad("%v", err)
			}
		}
		for j, path := range e.Paths {
			if !strings.HasPrefix(path, "/") {
				bad("%s.paths[%d] must start with /", at, j)
			}
		}
		if len(e.Note) > maxDescription {
			bad("%s.note is longer than %d bytes", at, maxDescription)
		}
	}

	if err := ruleset.ValidateSubscriptions(p.RuleSets); err != nil {
		bad("rulesets: %v", err)
	}
	if len(errs) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %w", ErrInvalidPolicy, errors.Join(errs...))
}

func validateOverrideMap(name string, m map[string]string, allowWildcard bool, valid func(string) bool, allowedValues string, bad func(string, ...any)) {
	for _, key := range sortedKeys(m) {
		val := m[key]
		at := name + "." + key
		if !overridePattern.MatchString(key) && (!allowWildcard || key != GroupWildcard) {
			bad("%s: key must match %s", at, overridePattern)
		}
		if !valid(val) {
			bad("%s %q is not %s", at, val, allowedValues)
		}
	}
}

func validateSecurity(at string, s SecurityPolicy, bad func(string, ...any)) {
	if s.ProviderCredentials != Allow && s.ProviderCredentials != Block {
		bad("%s.provider_credentials %q is not allow or block", at, s.ProviderCredentials)
	}
	if s.OnUnsupported != Block && s.OnUnsupported != Pass {
		bad("%s.on_unsupported %q is not block or pass", at, s.OnUnsupported)
	}
	if s.FileOperations != Block && s.FileOperations != Allow {
		bad("%s.file_operations %q is not block or allow", at, s.FileOperations)
	}
	if !ValidTelemetry(s.Telemetry) {
		bad("%s.telemetry %q is not mask, drop or block", at, s.Telemetry)
	}
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// normalize drops empty override maps so equal policies encode to equal bytes.
func normalize(p *RuntimePolicy) {
	if len(p.GroupOverrides) == 0 {
		p.GroupOverrides = nil
	}
	if len(p.RuleOverrides) == 0 {
		p.RuleOverrides = nil
	}
	if len(p.GroupMasks) == 0 {
		p.GroupMasks = nil
	}
	if len(p.RuleMasks) == 0 {
		p.RuleMasks = nil
	}
}
