package geocoord

import (
	"regexp"
	"strings"
	"testing"
)

// Shape checks include the separators, hemisphere placement and precision the
// model sees. Parsing the result also checks both output axes and their limits.
func TestAnglesRoundTripShape(t *testing.T) {
	cases := []struct{ raw, shape string }{
		{"55,7558; 37,6173", `[+-]?\d{1,2},\d{4}; [+-]?\d{1,3},\d{4}`},
		{"55, 37", `[+-]?\d{1,2}, [+-]?\d{1,3}`},
		{"55.75°N 37.6°E", `\d{1,2}\.\d{2}°[NS] \d{1,3}\.\d°[EW]`},
		{"E 137.500 N 55.75", `[EW] \d{1,3}\.\d{3} [NS] \d{1,2}\.\d{2}`},
		{"55d45m21sN 37d37m03sE", `\d{1,2}d\d{1,2}m\d{1,2}s[NS] \d{1,3}d\d{1,2}m\d{2}s[EW]`},
		{"55°45.348′N 37°37.038′E", `\d{1,2}°\d{1,2}\.\d{3}′[NS] \d{1,3}°\d{1,2}\.\d{3}′[EW]`},
		{"55°45′21″ с. ш., 37°37′03″ в. д.", `\d{1,2}°\d{1,2}′\d{1,2}″ [сю]\. ш\., \d{1,3}°\d{1,2}′\d{2}″ [вз]\. д\.`},
		{"N 55 45 21; E 037 37 03", `[NS] \d{1,2} \d{1,2} \d{1,2}; [EW] \d{3} \d{1,2} \d{2}`},
		{"55:45:21N,37:37:03E", `\d{1,2}:\d{1,2}:\d{1,2}[NS],\d{1,3}:\d{1,2}:\d{2}[EW]`},
		{"55.7 ю.ш. 137.8 з.д.", `\d{1,2}\.\d [сю]\.ш\. \d{1,3}\.\d [вз]\.д\.`},
		{"+55.75+037.61+0140/", `[+-]\d{2}\.\d{2}[+-]\d{3}\.\d{2}\+0140/`},
		{"+5545.300-03737.600/", `[+-]\d{4}\.\d{3}[+-]\d{5}\.\d{3}/`},
		{"-554521.12+1373711.34-011.0/", `[+-]\d{6}\.\d{2}[+-]\d{7}\.\d{2}-011\.0/`},
	}
	for _, tc := range cases {
		t.Run(tc.raw, func(t *testing.T) {
			point, ok := ParseAngles(tc.raw)
			if !ok {
				t.Fatalf("not parsed: %s", tc.raw)
			}
			for i := 0; i < 4; i++ {
				seed := [32]byte{byte(71 * i)}
				got := point.Render(seed)
				if got == tc.raw || !regexp.MustCompile("^(?:"+tc.shape+")$").MatchString(got) {
					t.Fatalf("rendered %q", got)
				}
				if _, ok := ParseAngles(got); !ok {
					t.Fatalf("rendered invalid %q", got)
				}
				if got != point.Render(seed) {
					t.Fatal("unstable")
				}
			}
			// The parser also reads a bare "d" unit, which the search leaves out.
			searchable := !strings.HasPrefix(tc.raw, "55,") && !strings.Contains(tc.raw, "d4")
			if found := regexp.MustCompile("^(?:" + AngularPattern + "|" + ISOPattern + ")$").MatchString(tc.raw); searchable && !found {
				t.Fatal("missing from search grammar")
			} else if strings.Contains(tc.raw, "d4") && found {
				t.Fatal("bare d unit in search grammar")
			}
		})
	}
}

func TestInvalidAngles(t *testing.T) {
	for _, s := range []string{"", "91.1; 10", "90.000000000000001; 0", "55°60′N 37°17′E", "55°45′60″N 37°37′01″E", "55°45.1′21″N 37°37′03″E", "37N 37S", "-55°N 37°E", "180°0′1″E 45°0′0″N", "12Q34, 20", "+5560.0+03745.0/", "+5555.0+037.0/", "+996000+0080000/"} {
		if _, ok := ParseAngles(s); ok {
			t.Errorf("accepted %q", s)
		}
	}
}
