package detect

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/andreeyka/llm-guard/engine/internal/alias"
	"github.com/andreeyka/llm-guard/engine/internal/geocoord"
)

// Macro is a named expression that a rule pattern writes as {{name}}. Long
// grammars, such as coordinate notation or the city dictionary, live next to
// the parsers and renderers that read the same values.
type Macro struct {
	Name, Description string
	expression        string
}

var macros = []Macro{
	{"known_city", "Every inflected form in the city dictionary, longest first", knownCityPattern()},
	{"geojson_position", "GeoJSON position: [longitude, latitude] with optional height", geocoord.GeoJSONPositionPattern},
	{"angular_coordinates", "A pair of angles with hemispheres or degree, minute and second units", geocoord.AngularPattern},
	{"plain_coordinates", "Two decimal or integer degrees, for labelled values", geocoord.PlainPattern},
	{"precise_pair", "Two decimal degrees with at least three fractional digits each", precisePair},
	{"grid_coordinates", "UTM, MGRS or USNG reference, or a full Plus Code", geocoord.GridPattern},
	{"iso_coordinates", "Compact ISO 6709 string ending in /", geocoord.ISOPattern},
	{"coordinate_record", "NMEA sentence, GPX attributes, WKT or KML geometry", geocoord.RecordPattern},
	{"google_point", "Google Maps !3dLAT!4dLON data pair", geocoord.GooglePointPattern},
	{"geohash", "Geohash cell", geocoord.GeohashPattern},
	{"short_plus_code", "Plus Code without its area prefix", geocoord.ShortPlusPattern},
	{"map_pair", "Latitude and longitude as a map URL writes them", geocoord.MapPairPattern},
	{"slippy_pair", "Latitude/longitude of a slippy map fragment", geocoord.SlippyPairPattern},
	{"labeled_angles", "Latitude and longitude members with their names", geocoord.LabeledAnglesPattern},
}

// Macros lists the expressions available to rule patterns.
func Macros() []Macro { return slices.Clone(macros) }

var macroReference = regexp.MustCompile(`\{\{([a-z_]+)\}\}`)

// expandMacros replaces each {{name}} with its expression. A reference to an
// unknown name is an error rather than a literal, which would silently match
// nothing. Other braces, such as a template {{[^}]+}}, are left as written.
func expandMacros(pattern string) (string, error) {
	var unknown string
	expanded := macroReference.ReplaceAllStringFunc(pattern, func(reference string) string {
		name := reference[2 : len(reference)-2]
		at := slices.IndexFunc(macros, func(m Macro) bool { return m.Name == name })
		if at < 0 {
			unknown = name
			return reference
		}
		return "(?:" + macros[at].expression + ")"
	})
	if unknown != "" {
		return "", fmt.Errorf("unknown macro {{%s}}", unknown)
	}
	return expanded, nil
}

// Prefer longer forms at the same offset, so a whole name such as «Москвой»
// wins over a matching prefix.
func knownCityPattern() string {
	forms := alias.KnownCityForms()
	sort.SliceStable(forms, func(i, j int) bool { return len(forms[i]) > len(forms[j]) })
	for i, form := range forms {
		forms[i] = regexp.QuoteMeta(form)
	}
	return strings.Join(forms, "|")
}
