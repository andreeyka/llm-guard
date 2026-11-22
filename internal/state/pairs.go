package state

import (
	"errors"
	"llm-guard/internal/domain"
	"maps"
)

// Pairs belongs to one turn. Clone before sharing a snapshot with another turn.
type Pairs struct {
	values map[domain.Placeholder]domain.SecretText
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
func (p Pairs) Clone() Pairs { return Pairs{values: maps.Clone(p.values)} }
