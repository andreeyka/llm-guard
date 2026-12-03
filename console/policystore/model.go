// Package policystore is the console's runtime policy: one versioned
// document (security settings, group and rule overrides, mask modes,
// visual custom rules, exceptions and rule-set subscriptions) stored as a
// single-row state in SQLite with compare-and-swap updates and YAML/JSON
// export/import.
package policystore

import (
	"bytes"
	"encoding/json"

	"github.com/andreeyka/llm-guard/console/ruleset"
)

// SchemaVersion is the version of the RuntimePolicy document.
const SchemaVersion = 2

// Mask modes of rules and groups: how a rule replaces what it finds
// (engine/rules.MaskMode).
const (
	MaskToken  = "token"
	MaskAlias  = "alias"
	MaskRedact = "redact"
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

// Telemetry policy values.
const (
	TelemetryMask  = "mask"
	TelemetryDrop  = "drop"
	TelemetryBlock = "block"
)

// GroupWildcard is the GroupOverrides and GroupMasks key that applies to
// groups not named explicitly in the same map.
const GroupWildcard = "*"

// SecurityPolicy holds the request-level security switches.
type SecurityPolicy struct {
	ProviderCredentials string `json:"provider_credentials" yaml:"provider_credentials"` // "allow" | "block"
	ObserveStrict       bool   `json:"observe_strict,omitempty" yaml:"observe_strict,omitempty"`
	AuditRequired       bool   `json:"audit_required,omitempty" yaml:"audit_required,omitempty"`
	OnUnsupported       string `json:"on_unsupported" yaml:"on_unsupported"`           // "block" | "pass"
	FileOperations      string `json:"file_operations" yaml:"file_operations"`         // "block" | "allow"
	Telemetry           string `json:"telemetry,omitempty" yaml:"telemetry,omitempty"` // "mask" | "drop" | "block"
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
	SchemaVersion  int                    `json:"schema_version" yaml:"schema_version"`
	Security       SecurityPolicy         `json:"security" yaml:"security"`
	GroupOverrides map[string]string      `json:"group_overrides,omitempty" yaml:"group_overrides,omitempty"`
	RuleOverrides  map[string]string      `json:"rule_overrides,omitempty" yaml:"rule_overrides,omitempty"`
	GroupMasks     map[string]string      `json:"group_masks,omitempty" yaml:"group_masks,omitempty"`
	RuleMasks      map[string]string      `json:"rule_masks,omitempty" yaml:"rule_masks,omitempty"`
	CustomRules    []CustomRule           `json:"custom_rules,omitempty" yaml:"custom_rules,omitempty"`
	Exceptions     []PolicyException      `json:"exceptions,omitempty" yaml:"exceptions,omitempty"`
	RuleSets       []ruleset.Subscription `json:"rulesets,omitempty" yaml:"rulesets,omitempty"`
}

// DefaultSecurity is the security policy of a fresh store.
func DefaultSecurity() SecurityPolicy {
	return SecurityPolicy{ProviderCredentials: Allow, OnUnsupported: Block, FileOperations: Block, Telemetry: TelemetryMask}
}

// DefaultPolicy is the initial policy of a fresh store: schema v2 and default security.
func DefaultPolicy() RuntimePolicy {
	return RuntimePolicy{
		SchemaVersion: SchemaVersion,
		Security:      DefaultSecurity(),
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
