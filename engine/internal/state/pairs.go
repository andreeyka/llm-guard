package state

import (
	"errors"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"maps"
)

// Pairs belongs to one turn. Clone before sharing a snapshot with another turn.
type Pairs struct {
	values  map[domain.Placeholder]domain.SecretText
	aliases map[domain.Placeholder]domain.EntityType
	groups  map[domain.Placeholder]domain.Placeholder
	sources map[domain.Placeholder]PairSource
}

var ErrCollision = errors.New("placeholder already names a different value")

func (p *Pairs) Remember(k domain.Placeholder, v domain.SecretText) error {
	if k == "" || v.Reveal() == "" {
		return errors.New("empty replacement pair")
	}
	if existing, ok := p.Lookup(k); ok && existing != v {
		return ErrCollision
	}
	if p.values == nil {
		p.values = make(map[domain.Placeholder]domain.SecretText)
	}
	p.values[k] = v
	return nil
}
func (p Pairs) Lookup(k domain.Placeholder) (domain.SecretText, bool) {
	v, ok := p.values[k]
	return v, ok
}

// AliasForms is a read-only view for constructing a matcher on a snapshot.
func (p Pairs) AliasForms() map[domain.Placeholder]domain.EntityType { return p.aliases }

// RememberAlias registers the entire paradigm or leaves the snapshot unchanged.
func (p *Pairs) RememberAlias(kind domain.EntityType, forms map[string]string) error {
	if len(forms) == 0 {
		return errors.New("empty alias")
	}
	group := domain.Placeholder("")
	prepared := make(map[domain.Placeholder]domain.SecretText, len(forms))
	for form, source := range forms {
		k := domain.Placeholder(form)
		v, err := domain.NewSecretText(source)
		if err != nil || form == "" {
			return errors.New("invalid alias")
		}
		if existing, found := p.Lookup(k); found && existing != v {
			return ErrCollision
		}
		if group == "" || k < group {
			group = k
		}
		prepared[k] = v
	}
	if p.aliases == nil {
		p.aliases = make(map[domain.Placeholder]domain.EntityType)
		p.groups = make(map[domain.Placeholder]domain.Placeholder)
	}
	if p.values == nil {
		p.values = make(map[domain.Placeholder]domain.SecretText)
	}
	for k, v := range prepared {
		p.values[k] = v
		if _, known := p.aliases[k]; !known {
			p.aliases[k] = kind
			p.groups[k] = group
		}
	}
	return nil
}

// PairSource is immutable metadata for the first occurrence of a known token.
type PairSource struct {
	Origin domain.Origin
	RuleID domain.RuleID
	Type   domain.EntityType
}

func (p *Pairs) Attribute(k domain.Placeholder, source PairSource) {
	if _, ok := p.values[k]; !ok {
		return
	}
	if group, ok := p.groups[k]; ok {
		k = group
	}
	if _, ok := p.sources[k]; ok {
		return
	}
	if p.sources == nil {
		p.sources = make(map[domain.Placeholder]PairSource)
	}
	p.sources[k] = source
}
func (p Pairs) Source(k domain.Placeholder) (PairSource, bool) {
	if group, found := p.groups[k]; found {
		k = group
	}
	v, ok := p.sources[k]
	return v, ok
}

func (p Pairs) Clone() Pairs {
	return Pairs{values: maps.Clone(p.values), sources: maps.Clone(p.sources), aliases: maps.Clone(p.aliases), groups: maps.Clone(p.groups)}
}

func (p Pairs) sameMappings(other Pairs) bool {
	return maps.Equal(p.values, other.values) && maps.Equal(p.aliases, other.aliases) && maps.Equal(p.groups, other.groups)
}

// Entry is one replacement pair with its alias membership and provenance, the
// form a snapshot crosses a store or API boundary in. Group is the
// lexicographically smallest form of the alias; it is empty for a marker.
type Entry struct {
	Marker    domain.Placeholder
	Original  domain.SecretText
	AliasType domain.EntityType
	Group     domain.Placeholder
	Source    PairSource
	// Sourced is false when the pair has no recorded first occurrence.
	Sourced bool
}

// Entries returns a detached copy of every pair, in no particular order.
func (p Pairs) Entries() []Entry {
	out := make([]Entry, 0, len(p.values))
	for k, v := range p.values {
		e := Entry{Marker: k, Original: v}
		if kind, ok := p.aliases[k]; ok {
			e.AliasType, e.Group = kind, p.groups[k]
		}
		e.Source, e.Sourced = p.Source(k)
		out = append(out, e)
	}
	return out
}

// PairsFromEntries rebuilds pairs from Entries. Markers must be unique and
// nonempty; every alias form names a group that is itself a form of the same
// alias type, and provenance belongs to the group. Anything else is invalid.
func PairsFromEntries(entries []Entry) (Pairs, error) {
	var p Pairs
	invalid := errors.New("invalid replacement pairs")
	for _, e := range entries {
		if e.Marker == "" || e.Original.Reveal() == "" {
			return Pairs{}, invalid
		}
		if _, dup := p.values[e.Marker]; dup {
			return Pairs{}, invalid
		}
		if (e.AliasType == "") != (e.Group == "") {
			return Pairs{}, invalid
		}
		if p.values == nil {
			p.values = make(map[domain.Placeholder]domain.SecretText, len(entries))
		}
		p.values[e.Marker] = e.Original
		if e.AliasType != "" {
			if p.aliases == nil {
				p.aliases = make(map[domain.Placeholder]domain.EntityType)
				p.groups = make(map[domain.Placeholder]domain.Placeholder)
			}
			p.aliases[e.Marker], p.groups[e.Marker] = e.AliasType, e.Group
		}
	}
	for _, e := range entries {
		if e.AliasType != "" && (p.aliases[e.Group] != e.AliasType || p.groups[e.Group] != e.Group || e.Group > e.Marker) {
			return Pairs{}, invalid
		}
		if !e.Sourced {
			continue
		}
		key := e.Marker
		if e.Group != "" {
			key = e.Group
		}
		if old, ok := p.sources[key]; ok && old != e.Source {
			return Pairs{}, invalid
		}
		if p.sources == nil {
			p.sources = make(map[domain.Placeholder]PairSource)
		}
		p.sources[key] = e.Source
	}
	return p, nil
}

// SameMappings reports whether both hold the same markers, originals and
// alias groups, ignoring provenance.
func (p Pairs) SameMappings(other Pairs) bool { return p.sameMappings(other) }

// Len is the number of pairs.
func (p Pairs) Len() int { return len(p.values) }
