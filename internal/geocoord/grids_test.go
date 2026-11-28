package geocoord

import (
	"regexp"
	"strings"
	"testing"
)

func TestGridCodes(t *testing.T) {
	locator := regexp.MustCompile("(?i)^(?:" + GridPattern + ")$")
	for _, in := range []string{
		"31U 448251 5411932", "31 U 448251.25 mE, 5411932.80 mN", "04Q 500000 2240000",
		"31U DQ 48251 11932", "31UDQ4825111932", "4QFJ12345678", "4q fj 12 34",
		"849VCWC8+R9", "8fvc9g8f+6w", "8FVC9G8F+", "8FVC0000+",
	} {
		t.Run(in, func(t *testing.T) {
			if !locator.MatchString(in) {
				t.Fatal("not found by locator")
			}
			original, ok := ParseProjectedGrid(in)
			if !ok {
				t.Fatal("not parsed")
			}
			for i := 0; i < 256; i++ {
				seed := [32]byte{}
				for j := range seed {
					seed[j] = byte(i + j)
				}
				out := original.Render(seed)
				other, ok := ParseProjectedGrid(out)
				if out == in || !ok || other.kind != original.kind {
					t.Fatalf("bad replacement %q", out)
				}
				if strings.Count(in, " ") != strings.Count(out, " ") || strings.Count(in, "+") != strings.Count(out, "+") {
					t.Fatalf("format changed: %q", out)
				}
			}
		})
	}
}
func TestBadGridCoordinates(t *testing.T) {
	for _, in := range []string{
		"61U 448251 5411932", "31U 099999 5411932", "31U 448251 10000001",
		"31UDQ123", "31U DQ 123 12", "31UIO4825111932", "31UZQ4825111932", "32XMG1111",
		"8FVC0000+9G", "8F0C0000+", "8FV00000+", "8FVC9G8F+X", "XFVC9G8F+6W", "8XVC9G8F+6W",
	} {
		if _, ok := ParseProjectedGrid(in); ok {
			t.Errorf("accepted %q", in)
		}
	}
}
func TestGeohashCode(t *testing.T) {
	g, ok := ParseGrid("u4pruydqqvj")
	if !ok {
		t.Fatal("not parsed")
	}
	alias := g.Render([32]byte{})
	if len(alias) != 11 || alias == "u4pruydqqvj" {
		t.Fatal(alias)
	}
	if _, ok := ParseGrid(alias); !ok {
		t.Fatal(alias)
	}
	digits, _ := ParseGrid("333333")
	upperNoise := [32]byte{13, 14, 15, 16, 17, 18}
	if text := digits.Render(upperNoise); text != strings.ToLower(text) {
		t.Fatalf("numeric geohash emitted noncanonical uppercase %s", text)
	}
	uppercase, _ := ParseGrid("U4PRU")
	if text := uppercase.Render(upperNoise); text != strings.ToUpper(text) {
		t.Fatalf("lost case: %s", text)
	}
	if _, ok := ParseProjectedGrid("u4pruydqqvj"); ok {
		t.Fatal("unlabeled geohash")
	}
}

func TestShortAndAmbiguousGridReferences(t *testing.T) {
	for _, raw := range []string{"8F+6W", "9G8F+6W", "VC9G8F+6WWXX"} {
		grid, ok := ParseGrid(raw)
		if !ok || grid.kind != "shortPlus" {
			t.Fatalf("short code %q", raw)
		}
		if _, ok := ParseProjectedGrid(raw); ok {
			t.Fatalf("unlabeled short code %q", raw)
		}
		text := grid.Render([32]byte{})
		if strings.IndexByte(text, '+') != strings.IndexByte(raw, '+') || len(text) != len(raw) {
			t.Fatalf("format %q", text)
		}
		if _, ok := ParseGrid(text); !ok {
			t.Fatalf("invalid replacement %q", text)
		}
	}
	for _, raw := range []string{"8+6W", "9G8F+W", "9G8F+9L", "9G8F+4C68VX34"} {
		if _, ok := ParseGrid(raw); ok {
			t.Fatalf("invalid short code accepted: %q", raw)
		}
	}
	for _, raw := range []string{"7", "u4", "u4pr"} {
		grid, ok := ParseGrid(raw)
		if !ok || grid.Render([32]byte{}) != "" {
			t.Fatalf("unsafe short geohash %q", raw)
		}
	}
}
