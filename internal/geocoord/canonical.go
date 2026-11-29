package geocoord

import (
	"regexp"
	"strconv"
	"strings"
)

var numberToken = regexp.MustCompile(`[+-]?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?`)

// Canonical rewrites every number in text to its canonical decimal spelling,
// so 55.750, 5.575e1 and +55.75 share one lookup key. A model that echoes a
// coordinate through a JSON serializer still finds the alias it was given.
func Canonical(text string) string { return MapNumbers(text, CanonicalDecimal) }

// MapNumbers replaces every number in text with f of it.
func MapNumbers(text string, f func(string) string) string {
	return numberToken.ReplaceAllStringFunc(text, f)
}

// Numbers returns the numbers of text in order.
func Numbers(text string) []string { return numberToken.FindAllString(text, -1) }

// CanonicalDecimal uses decimal string arithmetic: close but distinct values
// stay distinct, unlike a round trip through float64.
func CanonicalDecimal(s string) string {
	s = strings.TrimSpace(s)
	negative := strings.HasPrefix(s, "-")
	number := strings.TrimPrefix(strings.TrimPrefix(s, "-"), "+")
	exponent := 0
	if i := strings.IndexAny(number, "eE"); i >= 0 {
		n, err := strconv.Atoi(number[i+1:])
		// Bound expansions from untrusted inputs such as 1e-99999999.
		if err != nil || n < -1024 || n > 1024 {
			return s
		}
		exponent = n
		number = number[:i]
	}
	whole, frac, _ := strings.Cut(number, ".")
	digits := whole + frac
	position := len(whole) + exponent
	switch {
	case position <= 0:
		whole, frac = "0", strings.Repeat("0", -position)+digits
	case position >= len(digits):
		whole, frac = digits+strings.Repeat("0", position-len(digits)), ""
	default:
		whole, frac = digits[:position], digits[position:]
	}
	whole = strings.TrimLeft(whole, "0")
	if whole == "" {
		whole = "0"
	}
	frac = strings.TrimRight(frac, "0")
	result := whole
	if frac != "" {
		result += "." + frac
	}
	if negative && result != "0" {
		result = "-" + result
	}
	return result
}
