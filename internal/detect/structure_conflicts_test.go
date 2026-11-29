package detect

import (
	"slices"
	"testing"

	"llm-guard/internal/catalog"
)

// A structure yields to an explicitly typed value it cuts through; without
// one, the same text keeps its structure.
func TestStructureYieldsToExplicitValue(t *testing.T) {
	e := fixtureEngine(t, "")
	checkParts(t, e, "geo:55,37,100", "coordinates=55,37")
	checkParts(t, e, "GPS:55,37", "coordinates=55,37")
	checkParts(t, e, "lat:55, lon:37", "coordinates=lat:55, lon:37")
	checkParts(t, e, "servers geo:8080, example:8081", "domain_name=geo", "port=8080", "domain_name=example", "port=8081")
}

func TestAuthorityBoundary(t *testing.T) {
	e := fixtureEngine(t, "")
	checkParts(t, e, "db.internal:5432", "domain_name=db.internal", "port=5432")
	for _, text := range []string{"ratio:12.5", "src/app.py:40", "a:b:80", `C:\x\y.py:3`, "main.go:12", "2026-11-28T12:30:00Z"} {
		checkParts(t, e, text)
	}
}

// A uri leaves undeclared query parameters open with their keys, and
// adjacent open parameters form one region that another rule may claim.
func TestOpenQueryRegion(t *testing.T) {
	e := fixtureEngine(t, "")
	checkParts(t, e, "https://maps.example/?mlon=37.62&mlat=55.75&token=abc123",
		"domain_name=maps.example", "coordinates=mlon=37.62&mlat=55.75", "secret=abc123")
	// The syntax of a uri stays its own: no other rule claims part of it.
	checkParts(t, e, "https://[dlp:user:abc12345]:pass@[dlp:domain:abc12345]:8443/sales", "secret=pass", "port=8443", "path_segment=sales")
}

// The map_point role exists only for a layout that declares it.
func TestMapPointRoleIsOptIn(t *testing.T) {
	const raw = "https://maps.example/maps/@55.751,37.618,15z/data=!4m2!3d55.751!4d37.618!16s#map=15/55.75/37.61"
	roles := func(fields map[string]catalog.FieldPolicy) []string {
		parts, ok := splitStructured(catalog.Layout{Format: "uri", Fields: fields}, raw)
		if !ok {
			t.Fatal("not a uri")
		}
		var got []string
		for _, p := range parts {
			got = append(got, p.name+"="+raw[p.start:p.end])
		}
		return got
	}
	plain := roles(map[string]catalog.FieldPolicy{"path_segment": {}})
	if want := []string{"host=maps.example", "path_segment=maps", "path_segment=@55.751,37.618,15z", "path_segment=data=!4m2!3d55.751!4d37.618!16s", "fragment=map=15/55.75/37.61"}; !slices.Equal(plain, want) {
		t.Fatalf("without the role: %q", plain)
	}
	split := roles(map[string]catalog.FieldPolicy{"map_point": {}})
	if want := []string{"host=maps.example", "path_segment=maps", "map_point=55.751,37.618", "path_segment=data=!4m2", "map_point=!3d55.751!4d37.618", "path_segment=!16s", "map_point=55.75/37.61"}; !slices.Equal(split, want) {
		t.Fatalf("with the role: %q", split)
	}
}

func TestOutsideNumberRow(t *testing.T) {
	e := fixtureEngine(t, "")
	checkParts(t, e, "1.234 5.678 9.012")
	checkParts(t, e, "at 55.7558 37.6173.", "coordinates=55.7558 37.6173")
	// A label identifies a point even inside a record.
	checkParts(t, e, "GPS 55.7558 37.6173 120", "coordinates=55.7558 37.6173")
}
