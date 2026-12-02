// Package policystore is the console's unified runtime policy: one
// versioned document (global mode, security settings, profiles, route
// policies, group and rule overrides with TTLs, visual custom rules,
// exceptions and rule-set subscriptions) stored as immutable revisions in
// SQLite with compare-and-swap updates, rollback, export/import and a TTL
// auto-reverter.
package policystore

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/andreeyka/llm-guard/console/ruleset"
)

// SchemaVersion is the version of the RuntimePolicy document.
const SchemaVersion = 1

// Modes.
const (
	ModeMask    = "mask"
	ModeRedact  = "redact"
	ModeObserve = "observe"
)

// Mask styles.
const (
	StyleClassic = "classic"
	StyleAliases = "aliases"
)

// Rule and group actions.
const (
	ActionEnforce  = "enforce"
	ActionObserve  = "observe"
	ActionDisabled = "disabled"
)

// Security setting values.
const (
	Allow = "allow"
	Block = "block"
	Pass  = "pass"
)

// GroupWildcard is the GroupActions key that applies to every group not
// named explicitly in the same map.
const GroupWildcard = "*"

// Built-in profile IDs.
const (
	ProfileDevCode      = "dev-code"
	ProfileCorporatePII = "corporate-pii"
	ProfileStrict       = "strict"
	ProfileAuditOnly    = "audit-only"
)

// GlobalMode is the process-wide masking mode. A temporary switch sets
// ExpiresAt with RestoreMode (and optionally RestoreStyle); ExpireDue
// restores them when it expires.
type GlobalMode struct {
	Mode         string     `json:"mode" yaml:"mode"`
	MaskStyle    string     `json:"mask_style,omitempty" yaml:"mask_style,omitempty"`
	AliasDomain  string     `json:"alias_domain,omitempty" yaml:"alias_domain,omitempty"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty" yaml:"expires_at,omitempty"`
	RestoreMode  string     `json:"restore_mode,omitempty" yaml:"restore_mode,omitempty"`
	RestoreStyle string     `json:"restore_style,omitempty" yaml:"restore_style,omitempty"`
}

// SecurityPolicy holds the request-level security switches.
type SecurityPolicy struct {
	ProviderCredentials string `json:"provider_credentials" yaml:"provider_credentials"` // "allow" | "block"
	ObserveStrict       bool   `json:"observe_strict,omitempty" yaml:"observe_strict,omitempty"`
	AuditRequired       bool   `json:"audit_required,omitempty" yaml:"audit_required,omitempty"`
	OnUnsupported       string `json:"on_unsupported" yaml:"on_unsupported"`   // "block" | "pass"
	FileOperations      string `json:"file_operations" yaml:"file_operations"` // "block" | "allow"
}

// Profile is a named bundle of mode, style, security overrides and group
// actions. GroupActions keys are group IDs or GroupWildcard.
type Profile struct {
	ID           string            `json:"id" yaml:"id"`
	Name         string            `json:"name" yaml:"name"`
	Description  string            `json:"description,omitempty" yaml:"description,omitempty"`
	BuiltIn      bool              `json:"built_in,omitempty" yaml:"built_in,omitempty"`
	Mode         string            `json:"mode,omitempty" yaml:"mode,omitempty"`
	MaskStyle    string            `json:"mask_style,omitempty" yaml:"mask_style,omitempty"`
	Security     *SecurityPolicy   `json:"security,omitempty" yaml:"security,omitempty"`
	GroupActions map[string]string `json:"group_actions,omitempty" yaml:"group_actions,omitempty"`
}

// RouteMatch selects requests. Empty lists match everything; within a list
// any entry may match, and every non-empty list must match.
type RouteMatch struct {
	Endpoints  []string `json:"endpoints,omitempty" yaml:"endpoints,omitempty"`
	Hosts      []string `json:"hosts,omitempty" yaml:"hosts,omitempty"`
	Providers  []string `json:"providers,omitempty" yaml:"providers,omitempty"`
	Models     []string `json:"models,omitempty" yaml:"models,omitempty"`
	Operations []string `json:"operations,omitempty" yaml:"operations,omitempty"`
	Callers    []string `json:"callers,omitempty" yaml:"callers,omitempty"`
}

// RoutePolicy overrides mode, style, profile and group actions for matching
// requests. Higher Priority wins.
type RoutePolicy struct {
	ID           string            `json:"id" yaml:"id"`
	Name         string            `json:"name" yaml:"name"`
	Enabled      bool              `json:"enabled" yaml:"enabled"`
	Priority     int               `json:"priority" yaml:"priority"`
	Match        RouteMatch        `json:"match" yaml:"match"`
	Mode         string            `json:"mode,omitempty" yaml:"mode,omitempty"`
	MaskStyle    string            `json:"mask_style,omitempty" yaml:"mask_style,omitempty"`
	ProfileID    string            `json:"profile_id,omitempty" yaml:"profile_id,omitempty"`
	GroupActions map[string]string `json:"group_actions,omitempty" yaml:"group_actions,omitempty"`
}

// ActionOverride sets a group or rule action, optionally until ExpiresAt.
// On expiry the override becomes RestoreAction, or is removed when
// RestoreAction is empty.
type ActionOverride struct {
	Action        string     `json:"action" yaml:"action"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty" yaml:"expires_at,omitempty"`
	RestoreAction string     `json:"restore_action,omitempty" yaml:"restore_action,omitempty"`
}

// PolicyException skips a value (exact Value or regex Pattern) for the
// selected types, rules, endpoints and paths.
type PolicyException struct {
	ID        string   `json:"id" yaml:"id"`
	Value     string   `json:"value,omitempty" yaml:"value,omitempty"`
	Pattern   string   `json:"pattern,omitempty" yaml:"pattern,omitempty"`
	Types     []string `json:"types,omitempty" yaml:"types,omitempty"`
	Rules     []string `json:"rules,omitempty" yaml:"rules,omitempty"`
	Endpoints []string `json:"endpoints,omitempty" yaml:"endpoints,omitempty"`
	Paths     []string `json:"paths,omitempty" yaml:"paths,omitempty"`
	Note      string   `json:"note,omitempty" yaml:"note,omitempty"`
	Enabled   bool     `json:"enabled" yaml:"enabled"`
}

// RuntimePolicy is the whole console-managed policy document.
type RuntimePolicy struct {
	SchemaVersion   int                       `json:"schema_version" yaml:"schema_version"`
	GlobalMode      GlobalMode                `json:"global_mode" yaml:"global_mode"`
	Security        SecurityPolicy            `json:"security" yaml:"security"`
	ActiveProfileID string                    `json:"active_profile_id,omitempty" yaml:"active_profile_id,omitempty"`
	Profiles        []Profile                 `json:"profiles,omitempty" yaml:"profiles,omitempty"`
	Routes          []RoutePolicy             `json:"routes,omitempty" yaml:"routes,omitempty"`
	GroupOverrides  map[string]ActionOverride `json:"group_overrides,omitempty" yaml:"group_overrides,omitempty"`
	RuleOverrides   map[string]ActionOverride `json:"rule_overrides,omitempty" yaml:"rule_overrides,omitempty"`
	CustomRules     []CustomRule              `json:"custom_rules,omitempty" yaml:"custom_rules,omitempty"`
	Exceptions      []PolicyException         `json:"exceptions,omitempty" yaml:"exceptions,omitempty"`
	RuleSets        []ruleset.Subscription    `json:"rulesets,omitempty" yaml:"rulesets,omitempty"`
}

// BuiltInProfiles returns fresh copies of the four built-in profiles.
func BuiltInProfiles() []Profile {
	return []Profile{
		{
			ID:          ProfileDevCode,
			Name:        "Dev / Code-Safe",
			Description: "Secrets are enforced; noisy prose PII is observed so source code and logs stay readable.",
			BuiltIn:     true,
			Mode:        ModeMask,
			MaskStyle:   StyleClassic,
			GroupActions: map[string]string{
				GroupWildcard:    ActionEnforce,
				"personal-names": ActionObserve,
				"ru-address":     ActionObserve,
				"geolocation":    ActionDisabled,
				"saas-gitleaks":  ActionDisabled,
			},
		},
		{
			ID:          ProfileCorporatePII,
			Name:        "Corporate PII (RU + Global)",
			Description: "Core secrets, RU and global PII, infrastructure and geolocation are enforced with stable aliases.",
			BuiltIn:     true,
			Mode:        ModeMask,
			MaskStyle:   StyleAliases,
			GroupActions: map[string]string{
				GroupWildcard:   ActionEnforce,
				"saas-gitleaks": ActionDisabled,
			},
		},
		{
			ID:          ProfileStrict,
			Name:        "Strict / Zero-Leak",
			Description: "Every enabled rule-set and group is enforced; provider credentials are blocked and observe mode stays strict.",
			BuiltIn:     true,
			Mode:        ModeMask,
			MaskStyle:   StyleAliases,
			Security: &SecurityPolicy{
				ProviderCredentials: Block,
				ObserveStrict:       true,
				AuditRequired:       true,
				OnUnsupported:       Block,
				FileOperations:      Block,
			},
			GroupActions: map[string]string{GroupWildcard: ActionEnforce},
		},
		{
			ID:           ProfileAuditOnly,
			Name:         "Audit Only",
			Description:  "Everything is observed and nothing is changed: a safe rollout mode.",
			BuiltIn:      true,
			Mode:         ModeObserve,
			GroupActions: map[string]string{GroupWildcard: ActionObserve},
		},
	}
}

// DefaultSecurity is the security policy of a fresh store.
func DefaultSecurity() SecurityPolicy {
	return SecurityPolicy{ProviderCredentials: Allow, OnUnsupported: Block, FileOperations: Block}
}

// DefaultPolicy is revision 1 of a fresh store: mask/classic, default
// security, the built-in profiles (none active) and nothing else.
func DefaultPolicy() RuntimePolicy {
	return RuntimePolicy{
		SchemaVersion: SchemaVersion,
		GlobalMode:    GlobalMode{Mode: ModeMask, MaskStyle: StyleClassic},
		Security:      DefaultSecurity(),
		Profiles:      BuiltInProfiles(),
	}
}

// Clone returns a deep copy of p.
func (p RuntimePolicy) Clone() RuntimePolicy {
	data, err := json.Marshal(p)
	if err != nil {
		panic(err) // RuntimePolicy is always encodable
	}
	var out RuntimePolicy
	if err := json.Unmarshal(data, &out); err != nil {
		panic(err)
	}
	return out
}

// canonical renders the stored form of a policy: compact JSON with struct
// field order and sorted map keys, so equal policies have equal bytes.
func canonical(p RuntimePolicy) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(p); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
