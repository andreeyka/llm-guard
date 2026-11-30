package geocoord

import (
	"regexp"
	"strings"
)

const (
	latKey               = `(?:m?lat|latitude|широта)`
	lonKey               = `(?:m?lon|long|lng|longitude|долгота)`
	keySep               = `[ \t]*[:=][ \t]*`
	fieldSep             = `(?:[ \t]*[,;&][ \t]*|[ \t]+)`
	labeledNumber        = sign + `[0-9]{1,3}` + frac
	mapNumber            = `[+-]?[0-9]{1,3}(?:\.[0-9]{1,15})?`
	mapComma             = `(?:,|%2[Cc])`
	MapPairPattern       = mapNumber + mapComma + mapNumber
	SlippyPairPattern    = mapNumber + `/` + mapNumber
	LabeledAnglesPattern = `(?:` + latKey + keySep + labeledNumber + fieldSep + lonKey + keySep + labeledNumber + `|` + lonKey + keySep + labeledNumber + fieldSep + latKey + keySep + labeledNumber + `)`
)

const GooglePointPattern = `!3d` + mapNumber + `!4d` + mapNumber

var googleAxesRE = regexp.MustCompile(`^!3d(` + mapNumber + `)!4d(` + mapNumber + `)$`)

var spaceDecimalsRE = regexp.MustCompile(`^(` + sign + `[0-9]{1,2},[0-9]{1,15})[\t\p{Zs}]+(` + sign + `[0-9]{1,3},[0-9]{1,15})$`)

var namedAxisRE = regexp.MustCompile(`(?i)(` + latKey + `|` + lonKey + `)` + keySep + `(` + labeledNumber + `)`)
var labeledPairRE = regexp.MustCompile(`(?i)^(?:` + LabeledAnglesPattern + `)$`)
var mapAxesRE = regexp.MustCompile(`(?i)^(?:(s?ll)=)?(` + mapNumber + `)(` + mapComma + `|/)(` + mapNumber + `)$`)

// Explicit query keys and separators identify latitude/longitude order even
// when coordinates are embedded in a larger URL. All other bytes stay public.
func parseLabeled(s string) (Angles, bool) {
	var a [2]axis
	// Resolve two comma decimals separated by spaces before treating either
	// comma as an axis separator (55,123 37,456).
	if m := spaceDecimalsRE.FindStringSubmatchIndex(s); m != nil {
		a[0].numbers = []interval{{m[2], m[3]}}
		a[1] = axis{numbers: []interval{{m[4], m[5]}}, longitude: true}
	} else if m := googleAxesRE.FindStringSubmatchIndex(s); m != nil {
		a[0].numbers = []interval{{m[2], m[3]}}
		a[1] = axis{numbers: []interval{{m[4], m[5]}}, longitude: true}
	} else if labeledPairRE.MatchString(s) {
		matches := namedAxisRE.FindAllStringSubmatchIndex(s, 2)
		for i, m := range matches {
			k := strings.ToLower(s[m[2]:m[3]])
			latitude := k == "lat" || k == "mlat" || k == "latitude" || k == "широта"
			a[i] = axis{numbers: []interval{{m[4], m[5]}}, longitude: !latitude}
		}
	} else if m := mapAxesRE.FindStringSubmatchIndex(s); m != nil {
		a[0].numbers = []interval{{m[4], m[5]}}
		a[1].numbers = []interval{{m[8], m[9]}}
		if m[2] >= 0 {
			if s[m[6]:m[7]] == "/" {
				return Angles{}, false
			}
			// ll means longitude/latitude for some map services and
			// latitude/longitude for others. When both are within +/-90,
			// emit both synthetic components inside that shared range.
			a[0].longitude = !validAxis(s, a[0])
			a[1].longitude = !validAxis(s, a[1])
			if a[0].longitude && a[1].longitude {
				return Angles{}, false
			}
		} else {
			a[1].longitude = true
		}
	} else {
		return Angles{}, false
	}
	if !validAxis(s, a[0]) || !validAxis(s, a[1]) {
		return Angles{}, false
	}
	return Angles{s, a}, true
}
