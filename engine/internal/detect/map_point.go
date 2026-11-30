package detect

import (
	"regexp"
	"strings"

	"github.com/andreeyka/llm-guard/engine/internal/geocoord"
)

// A map link carries its point in well-known places. The uri grammar splits
// it off as the map_point role, so a rule can hide the point as coordinates
// and leave the surrounding link alone.
var (
	// Google Maps: /@lat,lon,zoom. The zoom and the @ are map syntax.
	mapPath = regexp.MustCompile(`^@(` + geocoord.MapPairPattern + `)(?:,[0-9]{1,6}(?:\.[0-9]{1,5})?[zm])?$`)
	// OpenStreetMap: #map=zoom/lat/lon. The zoom is map syntax.
	mapFragment = regexp.MustCompile(`^map=[0-9]{1,2}(?:\.[0-9]+)?/(` + geocoord.SlippyPairPattern + `)$`)
	// Google Maps: !3dLAT!4dLON inside a data= segment of other parameters.
	googlePoint = regexp.MustCompile(geocoord.GooglePointPattern)
)

type mapPoint struct {
	start, end int
	// syntax reports that the rest of the component is public map syntax
	// rather than part of the component.
	syntax bool
}

// mapPointIn finds a validated point in a path segment or a fragment.
func mapPointIn(role, component string) (mapPoint, bool) {
	var at []int
	syntax := true
	switch {
	case role == "path_segment" && strings.HasPrefix(component, "@"):
		at = mapPath.FindStringSubmatchIndex(component)
	case role == "fragment" && strings.HasPrefix(component, "map="):
		at = mapFragment.FindStringSubmatchIndex(component)
	case role == "path_segment" && strings.HasPrefix(component, "data="):
		// The other data parameters keep the role of their segment.
		if m := googlePoint.FindStringIndex(component); m != nil && (m[1] == len(component) || component[m[1]] == '!') {
			at, syntax = []int{m[0], m[1], m[0], m[1]}, false
		}
	}
	if at == nil || !coordinatePair(component[at[2]:at[3]]) {
		return mapPoint{}, false
	}
	return mapPoint{start: at[2], end: at[3], syntax: syntax}, true
}
