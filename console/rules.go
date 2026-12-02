package console

import "encoding/json"

// RuleRequest names one rule.
type RuleRequest struct {
	Meta
	Rule string `json:"rule"`
}

// RulePageRequest pages over the items of one rule.
type RulePageRequest struct {
	RuleRequest
	PageQuery
}

// RuleSource is the source of a rule version recorded by the journal.
type RuleSource struct {
	Meta
	Rule     string          `json:"rule"`
	Revision string          `json:"revision"`
	Version  string          `json:"version"`
	YAML     string          `json:"yaml"`
	Model    json.RawMessage `json:"model"`
	Editable bool            `json:"editable"`
	Console  bool            `json:"console"`
	Source   string          `json:"source"`
	RuleSet  string          `json:"ruleset,omitempty"`
}
