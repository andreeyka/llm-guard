package state

import (
	"errors"
	"llm-guard/internal/domain"
	"maps"
)

// Pairs belongs to one turn. Clone before sharing a snapshot with another turn.
type Pairs struct {
	values  map[domain.Placeholder]domain.SecretText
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
	if _, ok := p.sources[k]; ok {
		return
	}
	if p.sources == nil {
		p.sources = make(map[domain.Placeholder]PairSource)
	}
	p.sources[k] = source
}
func (p Pairs) Source(k domain.Placeholder) (PairSource, bool) { v, ok := p.sources[k]; return v, ok }

func (p Pairs) Clone() Pairs {
	return Pairs{values: maps.Clone(p.values), sources: maps.Clone(p.sources)}
}
