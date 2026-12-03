package policystore

import (
	"bytes"
	"context"
	"encoding/json"

	"github.com/andreeyka/llm-guard/console/ruleset"
)

// Policy sections reported by PolicyDiff.Sections, in this order.
const (
	SectionMode           = "global_mode"
	SectionSecurity       = "security"
	SectionProfile        = "active_profile"
	SectionProfiles       = "profiles"
	SectionRoutes         = "routes"
	SectionRuleSets       = "rulesets"
	SectionGroupOverrides = "group_overrides"
	SectionRuleOverrides  = "rule_overrides"
	SectionGroupMasks     = "group_masks"
	SectionRuleMasks      = "rule_masks"
	SectionCustomRules    = "custom_rules"
	SectionExceptions     = "exceptions"
)

// ValueChange is the old and new value of a scalar section.
type ValueChange struct {
	From any `json:"from"`
	To   any `json:"to"`
}

// SetChange lists the IDs (or map keys) added, removed and changed in a
// collection section.
type SetChange struct {
	Added   []string `json:"added,omitempty"`
	Removed []string `json:"removed,omitempty"`
	Changed []string `json:"changed,omitempty"`
}

// PolicyDiff is a structured summary of the change between two revisions.
// Nil fields are unchanged sections.
type PolicyDiff struct {
	FromRev        int64        `json:"from_rev"`
	ToRev          int64        `json:"to_rev"`
	Sections       []string     `json:"sections"`
	GlobalMode     *ValueChange `json:"global_mode,omitempty"`
	Security       *ValueChange `json:"security,omitempty"`
	ActiveProfile  *ValueChange `json:"active_profile,omitempty"`
	Profiles       *SetChange   `json:"profiles,omitempty"`
	Routes         *SetChange   `json:"routes,omitempty"`
	RuleSets       *SetChange   `json:"rulesets,omitempty"`
	GroupOverrides *SetChange   `json:"group_overrides,omitempty"`
	RuleOverrides  *SetChange   `json:"rule_overrides,omitempty"`
	GroupMasks     *SetChange   `json:"group_masks,omitempty"`
	RuleMasks      *SetChange   `json:"rule_masks,omitempty"`
	CustomRules    *SetChange   `json:"custom_rules,omitempty"`
	Exceptions     *SetChange   `json:"exceptions,omitempty"`
}

// DiffRevisions compares two stored revisions.
func (s *Store) DiffRevisions(ctx context.Context, fromRev, toRev int64) (PolicyDiff, error) {
	from, err := s.GetRevision(ctx, fromRev)
	if err != nil {
		return PolicyDiff{}, err
	}
	to, err := s.GetRevision(ctx, toRev)
	if err != nil {
		return PolicyDiff{}, err
	}
	d := DiffPolicies(from.Policy, to.Policy)
	d.FromRev, d.ToRev = fromRev, toRev
	return d, nil
}

// DiffPolicies compares two policies section by section.
func DiffPolicies(from, to RuntimePolicy) PolicyDiff {
	d := PolicyDiff{Sections: []string{}}
	value := func(section string, a, b any) *ValueChange {
		if equalJSON(a, b) {
			return nil
		}
		d.Sections = append(d.Sections, section)
		return &ValueChange{From: a, To: b}
	}
	set := func(section string, c *SetChange) *SetChange {
		if c != nil {
			d.Sections = append(d.Sections, section)
		}
		return c
	}
	d.GlobalMode = value(SectionMode, from.GlobalMode, to.GlobalMode)
	d.Security = value(SectionSecurity, from.Security, to.Security)
	d.ActiveProfile = value(SectionProfile, from.ActiveProfileID, to.ActiveProfileID)
	d.Profiles = set(SectionProfiles, diffByID(from.Profiles, to.Profiles, func(p Profile) string { return p.ID }))
	d.Routes = set(SectionRoutes, diffByID(from.Routes, to.Routes, func(r RoutePolicy) string { return r.ID }))
	d.RuleSets = set(SectionRuleSets, diffByID(from.RuleSets, to.RuleSets, func(r ruleset.Subscription) string { return r.ID }))
	d.GroupOverrides = set(SectionGroupOverrides, diffMap(from.GroupOverrides, to.GroupOverrides))
	d.RuleOverrides = set(SectionRuleOverrides, diffMap(from.RuleOverrides, to.RuleOverrides))
	d.GroupMasks = set(SectionGroupMasks, diffMap(from.GroupMasks, to.GroupMasks))
	d.RuleMasks = set(SectionRuleMasks, diffMap(from.RuleMasks, to.RuleMasks))
	d.CustomRules = set(SectionCustomRules, diffByID(from.CustomRules, to.CustomRules, func(r CustomRule) string { return r.ID }))
	d.Exceptions = set(SectionExceptions, diffByID(from.Exceptions, to.Exceptions, func(e PolicyException) string { return e.ID }))
	return d
}

func equalJSON(a, b any) bool {
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(ja, jb)
}

// diffByID compares two lists by ID. Reordering alone is not reported.
func diffByID[T any](from, to []T, id func(T) string) *SetChange {
	old := make(map[string]T, len(from))
	for _, v := range from {
		old[id(v)] = v
	}
	c := &SetChange{}
	seen := make(map[string]bool, len(to))
	for _, v := range to {
		k := id(v)
		seen[k] = true
		prev, ok := old[k]
		switch {
		case !ok:
			c.Added = append(c.Added, k)
		case !equalJSON(prev, v):
			c.Changed = append(c.Changed, k)
		}
	}
	for _, v := range from {
		if k := id(v); !seen[k] {
			c.Removed = append(c.Removed, k)
		}
	}
	if len(c.Added)+len(c.Removed)+len(c.Changed) == 0 {
		return nil
	}
	return c
}

func diffMap[V any](from, to map[string]V) *SetChange {
	c := &SetChange{}
	for _, k := range sortedKeys(to) {
		prev, ok := from[k]
		switch {
		case !ok:
			c.Added = append(c.Added, k)
		case !equalJSON(prev, to[k]):
			c.Changed = append(c.Changed, k)
		}
	}
	for _, k := range sortedKeys(from) {
		if _, ok := to[k]; !ok {
			c.Removed = append(c.Removed, k)
		}
	}
	if len(c.Added)+len(c.Removed)+len(c.Changed) == 0 {
		return nil
	}
	return c
}
