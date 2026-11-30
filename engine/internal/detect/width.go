package detect

import "regexp/syntax"

// Saturation only lowers the proven minimum, so it cannot undercount matches.
// Widths are UTF-8 byte lower bounds: counting one byte for each literal rune is
// conservative for Unicode/folding. Empty/unknown constructs prove zero bytes.
const minimumWidthCeiling = 1 << 20

func minimumMatchWidth(expr *syntax.Regexp) int {
	switch expr.Op {
	case syntax.OpLiteral:
		return min(len(expr.Rune), minimumWidthCeiling)
	case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return 1
	case syntax.OpCapture, syntax.OpPlus:
		return minimumMatchWidth(expr.Sub[0])
	case syntax.OpRepeat:
		width := minimumMatchWidth(expr.Sub[0])
		if expr.Min == 0 || width == 0 {
			return 0
		}
		if expr.Min > minimumWidthCeiling/width {
			return minimumWidthCeiling
		}
		return expr.Min * width
	case syntax.OpConcat:
		width := 0
		for _, sub := range expr.Sub {
			width += min(minimumWidthCeiling-width, minimumMatchWidth(sub))
		}
		return width
	case syntax.OpAlternate:
		width := minimumWidthCeiling
		for _, sub := range expr.Sub {
			width = min(width, minimumMatchWidth(sub))
		}
		return width
	default:
		return 0
	}
}
