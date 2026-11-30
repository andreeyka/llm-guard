package geocoord

import (
	"regexp"
	"testing"
)

func TestLabeledAxes(t *testing.T) {
	for _, raw := range []string{"lat=55 lon=135", "longitude: 151.21, latitude: -33.86", "mlat=55.75&mlon=37.61", "долгота: 137,617; широта: 55,755", "sll=55,137", "ll=137.5%2C55.5", "55.5%2c37.2", "55.5/137.2"} {
		p, ok := ParseAngles(raw)
		if !ok {
			t.Errorf("rejected %q", raw)
			continue
		}
		out := p.Render([32]byte{42})
		if _, ok := ParseAngles(out); !ok || regexp.MustCompile(`[0-9+−-]+`).ReplaceAllString(raw, "#") != regexp.MustCompile(`[0-9+−-]+`).ReplaceAllString(out, "#") || out == raw {
			t.Errorf("%q => %q", raw, out)
		}
	}
	for _, bad := range []string{"lat=91 lon=170", "lon=1 lon=1", "ll=150,137", "91%2C55", "103/112", "1/2/3"} {
		if _, ok := ParseAngles(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}
