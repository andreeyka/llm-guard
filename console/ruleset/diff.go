package ruleset

import (
	"bytes"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
)

// UpdateDiff summarizes the change from the current to the available
// artifact of one subscription.
type UpdateDiff struct {
	ID                string        `json:"id"`
	FromVersion       string        `json:"from_version,omitempty"`
	ToVersion         string        `json:"to_version"`
	CurrentDigest     string        `json:"current_digest,omitempty"`
	AvailableDigest   string        `json:"available_digest"`
	AddedRules        []RuleSummary `json:"added_rules,omitempty"`
	RemovedRules      []RuleSummary `json:"removed_rules,omitempty"`
	ChangedRules      []RuleSummary `json:"changed_rules,omitempty"`
	AddedGroups       []GroupMeta   `json:"added_groups,omitempty"`
	RemovedGroups     []GroupMeta   `json:"removed_groups,omitempty"`
	ChangedGroups     []GroupMeta   `json:"changed_groups,omitempty"`
	WordlistsChanged  bool          `json:"wordlists_changed,omitempty"`
	DatasetsChanged   bool          `json:"datasets_changed,omitempty"`
	ExceptionsChanged bool          `json:"exceptions_changed,omitempty"`
	Downgrade         bool          `json:"downgrade,omitempty"`
}

// DiffArtifacts compares two artifacts by rule and group ID. A rule is
// changed when its canonical JSON differs. from may be the zero Artifact.
func DiffArtifacts(from, to Artifact) UpdateDiff {
	d := UpdateDiff{ID: to.ID, FromVersion: from.Version, ToVersion: to.Version}
	if from.Version != "" {
		d.Downgrade = CompareVersions(to.Version, from.Version) < 0
	}
	oldRules, oldOrder := indexRules(from)
	newRules, newOrder := indexRules(to)
	for _, id := range newOrder {
		next := newRules[id]
		prev, ok := oldRules[id]
		switch {
		case !ok:
			d.AddedRules = append(d.AddedRules, next.meta)
		case !bytes.Equal(prev.canonical, next.canonical):
			d.ChangedRules = append(d.ChangedRules, next.meta)
		}
	}
	for _, id := range oldOrder {
		if _, ok := newRules[id]; !ok {
			d.RemovedRules = append(d.RemovedRules, oldRules[id].meta)
		}
	}
	oldGroups := make(map[string]GroupMeta, len(from.Groups))
	for _, g := range from.Groups {
		oldGroups[g.ID] = g
	}
	newGroups := make(map[string]bool, len(to.Groups))
	for _, g := range to.Groups {
		newGroups[g.ID] = true
		prev, ok := oldGroups[g.ID]
		switch {
		case !ok:
			d.AddedGroups = append(d.AddedGroups, g)
		case prev != g:
			d.ChangedGroups = append(d.ChangedGroups, g)
		}
	}
	for _, g := range from.Groups {
		if !newGroups[g.ID] {
			d.RemovedGroups = append(d.RemovedGroups, g)
		}
	}
	d.WordlistsChanged = !maps.EqualFunc(from.Wordlists, to.Wordlists, slices.Equal)
	d.DatasetsChanged = !maps.EqualFunc(from.Datasets, to.Datasets, func(a, b json.RawMessage) bool {
		ca, errA := canonicalJSON(a)
		cb, errB := canonicalJSON(b)
		return errA == nil && errB == nil && bytes.Equal(ca, cb)
	})
	d.ExceptionsChanged = !reflect.DeepEqual(canonicalList(from.Exceptions), canonicalList(to.Exceptions))
	return d
}

type indexedRule struct {
	meta      RuleSummary
	canonical []byte
}

func indexRules(a Artifact) (map[string]indexedRule, []string) {
	out := make(map[string]indexedRule, len(a.Rules))
	order := make([]string, 0, len(a.Rules))
	for _, raw := range a.Rules {
		meta, err := ExtractRuleMeta(raw)
		if err != nil {
			continue
		}
		canonical, err := canonicalJSON(raw)
		if err != nil {
			canonical = raw
		}
		out[meta.ID] = indexedRule{meta: meta, canonical: canonical}
		order = append(order, meta.ID)
	}
	return out, order
}

func canonicalList(items []json.RawMessage) []string {
	out := make([]string, 0, len(items))
	for _, raw := range items {
		if c, err := canonicalJSON(raw); err == nil {
			out = append(out, string(c))
		} else {
			out = append(out, string(raw))
		}
	}
	return out
}
