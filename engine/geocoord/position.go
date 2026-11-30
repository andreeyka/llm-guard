package geocoord

import (
	"regexp"
	"strconv"
	"strings"
)

// A position is longitude first. The catalog requires the enclosing GeoJSON
// property name so unrelated JSON arrays are not identified as coordinates.
const (
	jsonWS                 = `[ \t\r\n]*`
	jsonCoordNum           = `-?(?:0|[1-9][0-9]{0,2})(?:\.[0-9]{1,15})?(?:[eE][+-]?[0-9]{1,2})?`
	jsonHeight             = `-?(?:0|[1-9][0-9]{0,8})(?:\.[0-9]{1,15})?(?:[eE][+-]?[0-9]{1,2})?`
	GeoJSONPositionPattern = `\[` + jsonWS + jsonCoordNum + jsonWS + `,` + jsonWS + jsonCoordNum + `(?:` + jsonWS + `,` + jsonWS + jsonHeight + `)?` + jsonWS + `\]`
)

var jsonPositionRE = regexp.MustCompile("^" + GeoJSONPositionPattern + "$")
var jsonOrdinateRE = regexp.MustCompile(jsonCoordNum)

func parsePosition(s string) (Angles, bool) {
	if !jsonPositionRE.MatchString(s) {
		return Angles{}, false
	}
	num := jsonOrdinateRE.FindAllStringIndex(s, 2)
	p := Angles{text: s}
	for i, m := range num {
		n, err := strconv.ParseFloat(s[m[0]:m[1]], 64)
		limit := float64(180 - i*90)
		if err != nil || n < -limit || n > limit {
			return Angles{}, false
		}
		p.axes[i] = axis{numbers: []interval{{m[0], m[1]}}, longitude: i == 0}
	}
	return p, true
}

// Scientific JSON numbers rarely use many mantissa digits. Emit values small
// enough that rounding to a single significant digit stays in range.
func scientificDegrees(original string, digest [32]byte) string {
	i := strings.IndexAny(original, "eE")
	before := original[:i]
	precision := 0
	if dot := strings.IndexByte(before, '.'); dot >= 0 {
		precision = len(before) - dot - 1
	}
	source, _ := strconv.ParseFloat(original, 64)
	n := float64(10 + int(digest[0])%75)
	if digest[1]&1 == 1 {
		n = -n
	}
	for {
		out := strconv.FormatFloat(n, original[i], precision, 64)
		if value, _ := strconv.ParseFloat(out, 64); value != source {
			return out
		}
		n = -n
	}
}
