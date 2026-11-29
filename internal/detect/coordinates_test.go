package detect

import (
	"slices"
	"testing"

	"llm-guard/internal/domain"
)

func TestCoordinateNotations(t *testing.T) {
	e := fixtureEngine(t, "")
	for _, tc := range []struct {
		text string
		want []string
	}{
		{"55,7558; 37,6173", []string{"55,7558; 37,6173"}},
		{"GPS: 55, 37", []string{"55, 37"}},
		{"prices: 55, 37", nil},
		{"55.7558 37.6173", []string{"55.7558 37.6173"}},
		{"55,7558 37,6173", []string{"55,7558 37,6173"}},
		{"1.234 2.345 3.456", nil},
		{"55.2 37.2", nil},
		{"1.2.3.456 4.5.6.789", nil},
		{"https://maps.example/place/data=!4m2!3d55.75!4d137.62!6m7", []string{"!3d55.75!4d137.62"}},
		{"геопозиция: -33.8 151", []string{"-33.8 151"}},
		{"geo:55.755,137.617,100;u=10", []string{"55.755,137.617"}},
		{"geo:55,37,100;u=10", []string{"55,37"}},
		{"https://maps.example/maps/@55,37,10z", []string{"55,37"}},
		{"https://maps.example/?center=55,37&zoom=10", []string{"55,37"}},
		{"https://maps.example/?ll=137%2C55", []string{"ll=137%2C55"}},
		{"https://maps.example/?q=55%2C137", []string{"55%2C137"}},
		{"https://maps.example/#map=9/55.75/137.62", []string{"55.75/137.62"}},
		{"https://maps.example/?mlon=137.62&mlat=55.75", []string{"mlon=137.62&mlat=55.75"}},
		{"широта: 55,75; долгота: 137,62", []string{"широта: 55,75; долгота: 137,62"}},
		{"coordinates: 90,181", nil},
		{"55°45.348′N 37°37.038′E", []string{"55°45.348′N 37°37.038′E"}},
		{"N55°45.348′ E37°37.038′", []string{"N55°45.348′ E37°37.038′"}},
		{"37.6173°E, 55.7558°N", []string{"37.6173°E, 55.7558°N"}},
		{"55°45′21″ с. ш., 37°37′03″ в. д.", []string{"55°45′21″ с. ш., 37°37′03″ в. д."}},
		{"+4042.768-07400.358/", []string{"+4042.768-07400.358/"}},
		{"33U 448251 5411932", []string{"33U 448251 5411932"}},
		{"31UDQ4825111932", []string{"31UDQ4825111932"}},
		{"849VCWC8+R9", []string{"849VCWC8+R9"}},
		{"geohash: u09tunqu", []string{"u09tunqu"}},
		{"token=u09tunqu", nil},
	} {
		t.Run(tc.text, func(t *testing.T) {
			scan, err := e.Detect(t.Context(), tc.text)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, f := range scan.Findings {
				if f.Type == domain.EntityTypeCoordinates {
					got = append(got, tc.text[f.Span.Start:f.Span.End])
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("coordinates %q, want %q; findings %+v", got, tc.want, scan.Findings)
			}
		})
	}
}

func TestHostNamedGeoKeepsPort(t *testing.T) {
	e := fixtureEngine(t, "")
	checkParts(t, e, "servers geo:8080, example:8081", "domain_name=geo", "port=8080", "domain_name=example", "port=8081")
}
