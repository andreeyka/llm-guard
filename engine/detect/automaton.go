package detect

import (
	"unicode"
	"unicode/utf8"
)

// automaton is an ASCII-case-folding Aho–Corasick matcher. Non-ASCII bytes
// are matched verbatim, so Unicode case conversion is a caller decision.
// Transitions are stored per byte class: every byte that occurs in no
// pattern shares one column, so a row stays small and hot rows stay cached.
type automaton struct {
	classes [256]uint8
	width   int
	next    []uint32 // next[node*width+class]
	outputs [][]int
}

func foldByte(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func buildAutomaton(patterns []string) automaton {
	var a automaton
	a.width = 1 // column 0: bytes outside every pattern
	for _, pattern := range patterns {
		for i := 0; i < len(pattern); i++ {
			if b := foldByte(pattern[i]); a.classes[b] == 0 {
				a.classes[b] = uint8(a.width)
				a.width++
			}
		}
	}
	for b := byte('A'); b <= 'Z'; b++ {
		a.classes[b] = a.classes[foldByte(b)]
	}
	a.next = make([]uint32, a.width)
	a.outputs = make([][]int, 1)
	for index, pattern := range patterns {
		if pattern == "" {
			continue
		}
		var node uint32
		for i := 0; i < len(pattern); i++ {
			at := int(node)*a.width + int(a.classes[pattern[i]])
			if a.next[at] == 0 {
				a.next[at] = uint32(len(a.outputs))
				a.next = append(a.next, make([]uint32, a.width)...)
				a.outputs = append(a.outputs, nil)
			}
			node = a.next[at]
		}
		a.outputs[node] = append(a.outputs[node], index)
	}
	var queue []uint32
	fallback := make([]uint32, len(a.outputs))
	for _, successor := range a.next[:a.width] {
		if successor != 0 {
			queue = append(queue, successor)
		}
	}
	for i := 0; i < len(queue); i++ {
		current := queue[i]
		fail := fallback[current]
		row := a.next[int(current)*a.width : int(current+1)*a.width]
		for class, successor := range row {
			next := a.next[int(fail)*a.width+class]
			if successor == 0 {
				row[class] = next
				continue
			}
			fallback[successor] = next
			a.outputs[successor] = append(a.outputs[successor], a.outputs[next]...)
			queue = append(queue, successor)
		}
	}
	return a
}

// step follows one byte of text.
func (a *automaton) step(node uint32, b byte) uint32 {
	return a.next[int(node)*a.width+int(a.classes[b])]
}

func (a automaton) scan(text string, emit func(pattern, end int) error) error {
	var node uint32
	for i := 0; i < len(text); i++ {
		node = a.step(node, text[i])
		for _, pattern := range a.outputs[node] {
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
			node = a.step(node, byte(folded))
		} else {
			var encoded [utf8.UTFMax]byte
			n := utf8.EncodeRune(encoded[:], folded)
			for i := 0; i < n; i++ {
				node = a.step(node, encoded[i])
			}
		}
		for _, pattern := range a.outputs[node] {
			if err := emit(pattern, start); err != nil {
				return err
			}
		}
	}
	return nil
}
