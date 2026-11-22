package detect

import "regexp/syntax"

// presence condition is a necessary test on the byte inventory of the input.
// Concatenation requires each component; alternation needs one possible branch.
type presenceCondition struct {
	bytes byteSet
	all   []presenceCondition
	any   []presenceCondition
}

func (c presenceCondition) unrestricted() bool {
	return c.bytes == (byteSet{}) && len(c.all)+len(c.any) == 0
}

func (c presenceCondition) possible(present byteSet) bool {
	if c.bytes != (byteSet{}) && !c.bytes.intersects(present) {
		return false
	}
	for _, part := range c.all {
		if !part.possible(present) {
			return false
		}
	}
	for _, part := range c.any {
		if part.possible(present) {
			return true
		}
	}
	return len(c.any) == 0
}

func requiredPresence(re *syntax.Regexp) presenceCondition {
	switch re.Op {
	case syntax.OpLiteral:
		switch len(re.Rune) {
		case 0:
			return presenceCondition{}
		case 1:
			return runePresence(re.Rune[0], re.Flags)
		default:
			all := make([]presenceCondition, 0, len(re.Rune))
			for _, r := range re.Rune {
				all = append(all, runePresence(r, re.Flags))
			}
			return presenceCondition{all: all}
		}
	case syntax.OpCharClass:
		mask, _ := firstPrefix(re)
		return presenceCondition{bytes: mask}
	case syntax.OpCapture, syntax.OpPlus:
		return requiredPresence(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return requiredPresence(re.Sub[0])
		}
	case syntax.OpConcat:
		var all []presenceCondition
		for _, sub := range re.Sub {
			if c := requiredPresence(sub); !c.unrestricted() {
				all = append(all, c)
			}
		}
		return presenceCondition{all: all}
	case syntax.OpAlternate:
		var any []presenceCondition
		for _, sub := range re.Sub {
			c := requiredPresence(sub)
			if c.unrestricted() {
				return presenceCondition{}
			}
			any = append(any, c)
		}
		return presenceCondition{any: any}
	}
	return presenceCondition{}
}

func runePresence(r rune, flags syntax.Flags) presenceCondition {
	var set byteSet
	forRunes(r, flags, func(folded rune) { addRuneRange(&set, folded, folded) })
	return presenceCondition{bytes: set}
}
