package catalog

import (
	"llm-guard/internal/domain"
	"fmt"
)

// ConfigErrorKind is a closed, non-sensitive configuration failure vocabulary.
type ConfigErrorKind string

const (
	ConfigErrorInvalidYAML      ConfigErrorKind = "invalid_yaml"
	ConfigErrorInvalidVersion   ConfigErrorKind = "invalid_version"
	ConfigErrorInvalidRule      ConfigErrorKind = "invalid_rule"
	ConfigErrorInvalidRegex     ConfigErrorKind = "invalid_regex"
	ConfigErrorUnknownFlag      ConfigErrorKind = "unknown_regex_flag"
	ConfigErrorUnknownValidator ConfigErrorKind = "unknown_validator"
	ConfigErrorInvalidGroup     ConfigErrorKind = "invalid_mask_group"
	ConfigErrorInvalidLayout    ConfigErrorKind = "invalid_layout"
	ConfigErrorDuplicateRule    ConfigErrorKind = "duplicate_rule"
)

func (k ConfigErrorKind) Description() string {
	switch k {
	case ConfigErrorInvalidYAML:
		return "Invalid or unknown YAML structure"
	case ConfigErrorInvalidVersion:
		return "Unsupported policy or catalog version"
	case ConfigErrorInvalidRule:
		return "Missing or unknown typed rule field"
	case ConfigErrorInvalidRegex:
		return "Invalid or unsupported regular expression"
	case ConfigErrorUnknownFlag:
		return "Unknown regular-expression flag"
	case ConfigErrorUnknownValidator:
		return "Unknown validator"
	case ConfigErrorInvalidGroup:
		return "Invalid capture group"
	case ConfigErrorInvalidLayout:
		return "Invalid masking layout"
	case ConfigErrorDuplicateRule:
		return "Duplicate rule identifier"
	default:
		return "Invalid configuration"
	}
}

// ConfigError contains only catalog identity, never request or original values.
type ConfigError struct {
	Kind   ConfigErrorKind
	RuleID domain.RuleID
}

func (e *ConfigError) Error() string {
	if e.RuleID != "" {
		return fmt.Sprintf("pii-guard: %s (rule %s)", e.Kind.Description(), e.RuleID)
	}
	return "pii-guard: " + e.Kind.Description()
}
