package policystore

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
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

func validAction(a string) bool {
	return a == ActionEnforce || a == ActionObserve || a == ActionDisabled
}

func validMode(m string) bool { return m == ModeMask || m == ModeRedact || m == ModeObserve }

// ValidMaskMode reports whether m is token, alias or redact.
func ValidMaskMode(m string) bool { return m == MaskToken || m == MaskAlias || m == MaskRedact }

// ValidTelemetry reports whether v is mask, drop or block.
func ValidTelemetry(v string) bool {
	return v == TelemetryMask || v == TelemetryDrop || v == TelemetryBlock
}

// Validate checks the whole policy: enums, unique IDs, references between
// sections, regexes, compiled custom rules and rule-set subscriptions.
func Validate(p RuntimePolicy) error {
	var errs []error
	bad := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf("%s", fmt.Sprintf(format, args...)))
	}
	if p.SchemaVersion != SchemaVersion {
		bad("schema_version %d is not supported (want %d)", p.SchemaVersion, SchemaVersion)
	}
	validateGlobalMode(p.GlobalMode, bad)
	validateSecurity("security", p.Security, bad)

	profiles := map[string]bool{}
	for i, pr := range p.Profiles {
		at := fmt.Sprintf("profiles[%d]", i)
		switch {
		case !slugPattern.MatchString(pr.ID):
			bad("%s.id %q must match %s", at, pr.ID, slugPattern)
		case profiles[pr.ID]:
			bad("%s.id %q is duplicated", at, pr.ID)
		}
		profiles[pr.ID] = true
		if strings.TrimSpace(pr.Name) == "" {
			bad("%s.name is empty", at)
		}
		if pr.Mode != "" && !validMode(pr.Mode) {
			bad("%s.mode %q is not mask, redact or observe", at, pr.Mode)
		}
		if pr.Security != nil {
			validateSecurity(at+".security", *pr.Security, bad)
		}
		validateGroupActions(at+".group_actions", pr.GroupActions, bad)
		validateGroupMasks(at+".group_masks", pr.GroupMasks, bad)
	}
	if p.ActiveProfileID != "" && !profiles[p.ActiveProfileID] {
		bad("active_profile_id %q names no profile", p.ActiveProfileID)
	}

	routes := map[string]bool{}
	for i, r := range p.Routes {
		at := fmt.Sprintf("routes[%d]", i)
		switch {
		case !slugPattern.MatchString(r.ID):
			bad("%s.id %q must match %s", at, r.ID, slugPattern)
		case routes[r.ID]:
			bad("%s.id %q is duplicated", at, r.ID)
		}
		routes[r.ID] = true
		if strings.TrimSpace(r.Name) == "" {
			bad("%s.name is empty", at)
		}
		if r.Mode != "" && !validMode(r.Mode) {
			bad("%s.mode %q is not mask, redact or observe", at, r.Mode)
		}
		if r.ProfileID != "" && !profiles[r.ProfileID] {
			bad("%s.profile_id %q names no profile", at, r.ProfileID)
		}
		m := r.Match
		for _, l := range []struct {
			name   string
			values []string
		}{{"endpoints", m.Endpoints}, {"hosts", m.Hosts}, {"providers", m.Providers}, {"models", m.Models}, {"operations", m.Operations}, {"callers", m.Callers}} {
			if err := checkList(at+".match."+l.name, l.values, false); err != nil {
				bad("%v", err)
			}
		}
		validateGroupActions(at+".group_actions", r.GroupActions, bad)
		validateGroupMasks(at+".group_masks", r.GroupMasks, bad)
	}

	for _, o := range []struct {
		name string
		m    map[string]ActionOverride
	}{{"group_overrides", p.GroupOverrides}, {"rule_overrides", p.RuleOverrides}} {
		for _, key := range sortedKeys(o.m) {
			ov := o.m[key]
			at := o.name + "." + key
			if !overridePattern.MatchString(key) {
				bad("%s: key must match %s", at, overridePattern)
			}
			if !validAction(ov.Action) {
				bad("%s.action %q is not enforce, observe or disabled", at, ov.Action)
			}
			if ov.RestoreAction != "" && !validAction(ov.RestoreAction) {
				bad("%s.restore_action %q is not enforce, observe or disabled", at, ov.RestoreAction)
			}
			if ov.RestoreAction != "" && ov.ExpiresAt == nil {
				bad("%s.restore_action requires expires_at", at)
			}
		}
	}

	for _, o := range []struct {
		name string
		m    map[string]MaskOverride
	}{{"group_masks", p.GroupMasks}, {"rule_masks", p.RuleMasks}} {
		for _, key := range sortedKeys(o.m) {
			ov := o.m[key]
			at := o.name + "." + key
			if !overridePattern.MatchString(key) && (o.name != "group_masks" || key != GroupWildcard) {
				bad("%s: key must match %s", at, overridePattern)
			}
			if !ValidMaskMode(ov.MaskMode) {
				bad("%s.mask_mode %q is not token, alias or redact", at, ov.MaskMode)
			}
			if ov.RestoreMaskMode != "" && !ValidMaskMode(ov.RestoreMaskMode) {
				bad("%s.restore_mask_mode %q is not token, alias or redact", at, ov.RestoreMaskMode)
			}
			if ov.RestoreMaskMode != "" && ov.ExpiresAt == nil {
				bad("%s.restore_mask_mode requires expires_at", at)
			}
		}
	}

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

func validateGlobalMode(g GlobalMode, bad func(string, ...any)) {
	if !validMode(g.Mode) {
		bad("global_mode.mode %q is not mask, redact or observe", g.Mode)
	}
	switch {
	case g.ExpiresAt == nil && g.RestoreMode != "":
		bad("global_mode.restore_mode requires expires_at")
	case g.ExpiresAt != nil && !validMode(g.RestoreMode):
		bad("global_mode.restore_mode %q is not mask, redact or observe", g.RestoreMode)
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

// normalizeLegacySecurity fills in the default telemetry policy ("mask") for
// stored revisions and backup imports created before security.telemetry existed.
func normalizeLegacySecurity(p *RuntimePolicy) {
	if p.Security.Telemetry == "" {
		p.Security.Telemetry = TelemetryMask
	}
	for i := range p.Profiles {
		if p.Profiles[i].Security != nil && p.Profiles[i].Security.Telemetry == "" {
			p.Profiles[i].Security.Telemetry = TelemetryMask
		}
	}
}

func validateGroupActions(at string, m map[string]string, bad func(string, ...any)) {
	for _, key := range sortedKeys(m) {
		if key != GroupWildcard && !slugPattern.MatchString(key) {
			bad("%s: group %q must be %q or match %s", at, key, GroupWildcard, slugPattern)
		}
		if !validAction(m[key]) {
			bad("%s.%s %q is not enforce, observe or disabled", at, key, m[key])
		}
	}
}

func validateGroupMasks(at string, m map[string]string, bad func(string, ...any)) {
	for _, key := range sortedKeys(m) {
		if key != GroupWildcard && !slugPattern.MatchString(key) {
			bad("%s: group %q must be %q or match %s", at, key, GroupWildcard, slugPattern)
		}
		if !ValidMaskMode(m[key]) {
			bad("%s.%s %q is not token, alias or redact", at, key, m[key])
		}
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

// normalize puts times in UTC so equal policies encode to equal bytes.
func normalize(p *RuntimePolicy) {
	utc := func(t *time.Time) *time.Time {
		if t == nil {
			return nil
		}
		u := t.UTC()
		return &u
	}
	p.GlobalMode.ExpiresAt = utc(p.GlobalMode.ExpiresAt)
	for _, m := range []map[string]ActionOverride{p.GroupOverrides, p.RuleOverrides} {
		for k, ov := range m {
			ov.ExpiresAt = utc(ov.ExpiresAt)
			m[k] = ov
		}
	}
	for _, m := range []map[string]MaskOverride{p.GroupMasks, p.RuleMasks} {
		for k, ov := range m {
			ov.ExpiresAt = utc(ov.ExpiresAt)
			m[k] = ov
		}
	}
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
