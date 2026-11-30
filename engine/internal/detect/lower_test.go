package detect

import (
	"testing"

	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

// The ASCII path of pythonLower must equal the Unicode caser it bypasses.
func TestASCIILowerEqualsCaser(t *testing.T) {
	var all []byte
	for b := 0; b < 128; b++ {
		all = append(all, byte(b))
	}
	for _, text := range []string{"", string(all), "ABC def", "Σ", "İstanbul", "MiXeD-123_Z"} {
		want := cases.Lower(language.Und).String(text)
		if got := pythonLower(text); got != want {
			t.Errorf("pythonLower(%q) = %q, want %q", text, got, want)
		}
	}
}
