package detect

import (
	"unicode"
	"unicode/utf8"
)

// automaton is an ASCII-case-folding Aho–Corasick matcher. Non-ASCII bytes
// are matched verbatim, so Unicode case conversion is a caller decision.
type automaton struct {
	nodes []automatonNode
}

type automatonNode struct {
	next    [256]uint32
	outputs []int
}

func foldByte(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func buildAutomaton(patterns []string) automaton {
	nodes := make([]automatonNode, 1)
	for index, pattern := range patterns {
		if pattern == "" {
			continue
		}
		var node uint32
		for i := 0; i < len(pattern); i++ {
			b := foldByte(pattern[i])
			if nodes[node].next[b] == 0 {
				nodes[node].next[b] = uint32(len(nodes))
				nodes = append(nodes, automatonNode{})
			}
			node = nodes[node].next[b]
		}
		nodes[node].outputs = append(nodes[node].outputs, index)
	}
	var queue []uint32
	fallback := make([]uint32, len(nodes))
	for _, successor := range nodes[0].next {
		if successor != 0 {
			queue = append(queue, successor)
		}
	}
	for i := 0; i < len(queue); i++ {
		current := queue[i]
		fail := fallback[current]
		for b, successor := range nodes[current].next {
			next := nodes[fail].next[b]
			if successor == 0 {
				nodes[current].next[b] = next
				continue
			}
			fallback[successor] = next
			nodes[successor].outputs = append(nodes[successor].outputs, nodes[next].outputs...)
			queue = append(queue, successor)
		}
	}
	// Form direct case-folded transitions once for the hot scan.
	for i := range nodes {
		for b := byte('A'); b <= 'Z'; b++ {
			nodes[i].next[b] = nodes[i].next[foldByte(b)]
		}
	}
	return automaton{nodes: nodes}
}

func (a automaton) scan(text string, emit func(pattern, end int) error) error {
	var node uint32
	for i := 0; i < len(text); i++ {
		node = a.nodes[node].next[text[i]]
		for _, pattern := range a.nodes[node].outputs {
			if err := emit(pattern, i+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// foldRune chooses a common representative for all members of Go's simple
// case-fold cycle, including the non-ASCII alternatives for K and S.
const commonRuneLimit = 0x500

var commonFolds = func() [commonRuneLimit]rune {
	var folds [commonRuneLimit]rune
	for r := range folds {
		folds[r] = genericFoldRune(rune(r))
	}
	return folds
}()

func foldRune(r rune) rune {
	if r < commonRuneLimit {
		return commonFolds[r]
	}
	return genericFoldRune(r)
}

func genericFoldRune(r rune) rune {
	if r < utf8.RuneSelf {
		return rune(foldByte(byte(r)))
	}
	best := unicode.ToLower(r)
	for fold := unicode.SimpleFold(r); fold != r; fold = unicode.SimpleFold(fold) {
		best = min(best, unicode.ToLower(fold))
	}
	return best
}

// scanFolded emits offsets in the original text, so equivalent runes with
// different UTF-8 widths do not shift candidate windows.
func (a automaton) scanFolded(text string, emit func(pattern, end int) error) error {
	var node uint32
	for start := 0; start < len(text); {
		r, width := utf8.DecodeRuneInString(text[start:])
		start += width
		folded := foldRune(r)
		if folded < utf8.RuneSelf {
			node = a.nodes[node].next[byte(folded)]
		} else {
			var encoded [utf8.UTFMax]byte
			n := utf8.EncodeRune(encoded[:], folded)
			for i := 0; i < n; i++ {
				node = a.nodes[node].next[encoded[i]]
			}
		}
		for _, pattern := range a.nodes[node].outputs {
			if err := emit(pattern, start); err != nil {
				return err
			}
		}
	}
	return nil
}
