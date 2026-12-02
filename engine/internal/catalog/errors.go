package catalog

import (
	"fmt"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// ConfigErrorKind is a closed, non-sensitive configuration failure vocabulary.
type ConfigErrorKind string

const (
	ConfigErrorInvalidYAML      ConfigErrorKind = "invalid_yaml"
	ConfigErrorInvalidVersion   ConfigErrorKind = "invalid_version"
	ConfigErrorInvalidRule      ConfigErrorKind = "invalid_rule"
	ConfigErrorInvalidScope     ConfigErrorKind = "invalid_scope"
	ConfigErrorInvalidRegex     ConfigErrorKind = "invalid_regex"
	ConfigErrorUnknownFlag      ConfigErrorKind = "unknown_regex_flag"
	ConfigErrorUnknownValidator ConfigErrorKind = "unknown_validator"
	ConfigErrorInvalidGroup     ConfigErrorKind = "invalid_mask_group"
	ConfigErrorInvalidLayout    ConfigErrorKind = "invalid_layout"
	ConfigErrorDuplicateRule    ConfigErrorKind = "duplicate_rule"
	ConfigErrorMissingRule      ConfigErrorKind = "missing_rule"
	ConfigErrorExample          ConfigErrorKind = "example_failed"
	ConfigErrorUnknownWordlist  ConfigErrorKind = "unknown_wordlist"
	ConfigErrorInvalidDataset   ConfigErrorKind = "invalid_dataset"
	ConfigErrorUnknownDataset   ConfigErrorKind = "unknown_dataset"
	ConfigErrorInvalidMask      ConfigErrorKind = "invalid_mask"
)

func (k ConfigErrorKind) Description() string {
	switch k {
	case ConfigErrorInvalidYAML:
		return "Invalid or unknown YAML structure"
	case ConfigErrorInvalidVersion:
		return "Unsupported policy or catalog version"
	case ConfigErrorInvalidRule:
		return "Missing or unknown typed rule field"
	case ConfigErrorInvalidScope:
		return "Invalid rule scope pattern"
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
	case ConfigErrorMissingRule:
		return "Override of a rule that is not in the catalog"
	case ConfigErrorExample:
		return "Rule example does not behave as declared"
	case ConfigErrorUnknownWordlist:
		return "Reference to a wordlist that is not defined"
	case ConfigErrorInvalidDataset:
		return "Invalid dataset"
	case ConfigErrorUnknownDataset:
		return "Reference to a dataset that is not defined"
	case ConfigErrorInvalidMask:
		return "Invalid masking configuration"
	default:
		return "Invalid configuration"
	}
}

// ConfigError contains only catalog identity, never request or original values.
type ConfigError struct {
	Kind   ConfigErrorKind
	RuleID domain.RuleID
	// Field is the YAML path of the offending value, such as "layout.parts[0]".
	Field string
	// Detail explains the failure in terms of the rule source, e.g. a regex syntax error.
	Detail string
}

func (e *ConfigError) Error() string {
	msg := "pii-guard: " + e.Kind.Description()
	if e.Field != "" {
		msg += " at " + e.Field
	}
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	if e.RuleID != "" {
		msg += fmt.Sprintf(" (rule %s)", e.RuleID)
	}
	return msg
}

func (e *ConfigError) at(field string) *ConfigError {
	e.Field = field
	return e
}

// LayerError names the rules file a failure comes from.
type LayerError struct {
	File string
	Err  error
}

func (e *LayerError) Error() string { return e.File + ": " + e.Err.Error() }
func (e *LayerError) Unwrap() error { return e.Err }
