package geocoord

import (
	"strconv"
	"strings"
	"testing"
)

func TestGeometryTextRoundTripShape(t *testing.T) {
	for _, raw := range []string{
		"LINESTRING (1 2, 3 4)",
		"MULTIPOINT ((1 2),(3 4))", "MULTIPOINT Z (1 2 30,3 4 40)",
		"POLYGON ((1.0 2.0,3.0 2.0,3.0 4.0,1.0 2.0))",
		"MULTILINESTRING ((1 2,3 4),(3 4,5 6))",
		"MULTIPOLYGON (((1 2,3 2,3 4,1 2)),((5 6,7 6,7 8,5 6)))",
		"<coordinates>1,2,30\n3,4,40 1,2,30</coordinates>",
		"<kml:coordinates>1,2 3,4</kml:coordinates>", "<gx:coord>37.6 55.7 123.5</gx:coord>",
	} {
		t.Run(raw, func(t *testing.T) {
			rec, ok := ParseRecord(raw)
			if !ok {
				t.Fatal("could not parse")
			}
			for i := 0; i < 20; i++ {
				seed := [32]byte{byte(i), byte(13 + i)}
				s := rec.Render(seed)
				if _, ok := ParseRecord(s); !ok || s == raw || s == "" {
					t.Fatalf("output %q", s)
				}
				if strings.Contains(raw, "POLYGON ((") && strings.Count(raw, "1.0 2.0") == 2 {
					points := strings.Split(strings.TrimSuffix(strings.TrimPrefix(s, "POLYGON (("), "))"), ",")
					if points[0] != points[len(points)-1] {
						t.Fatalf("ring opened: %s", s)
					}
				}
				if strings.HasPrefix(s, "<coordinates>") {
					points := strings.Fields(strings.TrimSuffix(strings.TrimPrefix(s, "<coordinates>"), "</coordinates>"))
					if len(points) != 3 || points[0] != points[2] || !strings.HasSuffix(points[0], ",30") {
						t.Fatal(s)
					}
				}
			}
		})
	}
}
func TestLargeAndProjectedGeometryIsOpaque(t *testing.T) {
	for _, s := range []string{
		"LINESTRING (" + strings.Repeat("120.1234 15.6789,", 65) + "120.1234 15.6789)",
		"LINESTRING (460000 3300000,460010 3300020)",
		"<coordinates>" + strings.Repeat("120.1234,15.6789 ", 65) + "120.1234,15.6789</coordinates>",
	} {
		record, ok := ParseRecord(s)
		if !ok || record.Render([32]byte{}) != "" {
			t.Fatalf("no fallback for %s", strconv.Quote(s[:20]))
		}
	}
}
