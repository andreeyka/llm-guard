package geocoord

import (
	"fmt"
	"regexp"
	"strings"
)

const (
	recordNumber = `[+-]?[0-9]{1,3}(?:\.[0-9]{1,15})?`

	gpxAttr   = `(?:lat|lon)[ \t]*=[ \t]*(?:"` + recordNumber + `"|'` + recordNumber + `')`
	nmeaTuple = `[0-9]{4}(?:\.[0-9]{1,15})?,[NS],[0-9]{5}(?:\.[0-9]{1,15})?,[EW]`
	nmeaFix   = `\$[A-Z]{2}(?:GGA|GLL|RMC|GNS),[a-zA-Z0-9.,+-]+(?:\*[0-9A-Fa-f]{2})?`
	// The surrounding record disambiguates axis order (WKT/KML use x,y).
	RecordPattern = `(?:` + wktGeometry + `|` + kmlGeometry + `|` + gpxAttr + `[ \t\r\n]+` + gpxAttr + `|` + nmeaFix + `|` + nmeaTuple + `)`
)

var (
	recordRE       = regexp.MustCompile(`^` + RecordPattern + `$`)
	numberInRecord = regexp.MustCompile(`[+-]?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?`)
	nmeaValues     = regexp.MustCompile(`^([+-])([0-9.]+)([+-])([0-9.]+)/$`)
)

type Record struct {
	text      string
	geometry  *textGeometry
	opaque    bool
	angles    Angles
	lat, lon  interval
	nmea      bool
	nmeaIndex int // index of latitude inside the comma-separated fields
}

// ParseRecord accepts position fixes, single-point geometry and GPX latitude/
// longitude attribute pairs. Numeric ranges are checked by the angular parser.
func ParseRecord(s string) (Record, bool) {
	if !recordRE.MatchString(s) {
		return Record{}, false
	}
	if s[0] == '<' || strings.IndexByte(s, '(') >= 0 {
		return parseTextGeometry(s)
	}
	if len(s) > 512 {
		return Record{}, false
	}
	if s[0] == '$' || s[0] >= '0' && s[0] <= '9' {
		return parseFix(s)
	}
	if !strings.Contains(s, "lat") || !strings.Contains(s, "lon") {
		return Record{}, false
	}
	num := numberInRecord.FindAllStringIndex(s, 3)
	if len(num) != 2 {
		return Record{}, false
	}
	lat, lon := num[0], num[1]
	if strings.HasPrefix(s, "lon") {
		lat, lon = lon, lat
	}
	a, ok := ParseAngles(s[lat[0]:lat[1]] + ";" + s[lon[0]:lon[1]])
	return Record{text: s, angles: a, lat: interval{lat[0], lat[1]}, lon: interval{lon[0], lon[1]}}, ok
}

func parseFix(s string) (Record, bool) {
	body, _, _ := strings.Cut(s, "*")
	fields := strings.Split(body, ",")
	var lat int
	switch s[3:6] {
	case "GLL":
		lat = 1
	case "GGA", "GNS":
		lat = 2
	case "RMC":
		lat = 3
	}
	if len(fields) <= lat+3 {
		return Record{}, false
	}
	toSigned := func(value, dir, pos, neg string, width int) string {
		whole, _, _ := strings.Cut(value, ".")
		if len(whole) != width {
			return ""
		}
		switch dir {
		case pos:
			return "+" + value
		case neg:
			return "-" + value
		}
		return ""
	}
	latitude := toSigned(fields[lat], fields[lat+1], "N", "S", 4)
	longitude := toSigned(fields[lat+2], fields[lat+3], "E", "W", 5)
	if latitude == "" || longitude == "" {
		return Record{}, false
	}
	a, ok := ParseAngles(latitude + longitude + "/")
	return Record{text: s, angles: a, nmea: true, nmeaIndex: lat}, ok
}

func (r Record) Render(seed [32]byte) string {
	if r.opaque {
		return ""
	}
	if r.geometry != nil {
		return r.geometry.render(r.text, seed)
	}
	masked := r.angles.Render(seed)
	if r.nmea {
		m := nmeaValues.FindStringSubmatch(masked)
		if m == nil {
			return ""
		}
		body, _, hasChecksum := strings.Cut(r.text, "*")
		fields := strings.Split(body, ",")
		i := r.nmeaIndex
		fields[i], fields[i+1], fields[i+2], fields[i+3] = m[2], "N", m[4], "E"
		if m[1] == "-" {
			fields[i+1] = "S"
		}
		if m[3] == "-" {
			fields[i+3] = "W"
		}
		body = strings.Join(fields, ",")
		if hasChecksum {
			var sum byte
			for j := 1; j < len(body); j++ {
				sum ^= body[j]
			}
			body += fmt.Sprintf("*%02X", sum)
		}
		return body
	}
	lat, lon, ok := strings.Cut(masked, ";")
	if !ok {
		return ""
	}
	first, second := r.lat, r.lon
	if first.start > second.start {
		first, second = second, first
		lat, lon = lon, lat
	}
	return r.text[:first.start] + lat + r.text[first.end:second.start] + lon + r.text[second.end:]
}
