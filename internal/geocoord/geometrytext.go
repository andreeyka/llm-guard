package geocoord

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
	"regexp"
	"strconv"
	"strings"
)

const (
	geometryWhite    = `[ \t\r\n]*`
	geometryTag      = geometryWhite + `(?i:ZM|Z|M)?` + geometryWhite
	groupNumbers     = `\([-+0-9.eE, \t\r\n]+\)`
	groupList        = `\(` + geometryWhite + groupNumbers + `(?:` + geometryWhite + `,` + geometryWhite + groupNumbers + `)*` + geometryWhite + `\)`
	groupPolygonList = `\(` + geometryWhite + groupList + `(?:` + geometryWhite + `,` + geometryWhite + groupList + `)*` + geometryWhite + `\)`
	wktGeometry      = `(?:(?i:POINT|LINESTRING|MULTIPOINT)` + geometryTag + groupNumbers + `|(?i:POLYGON|MULTILINESTRING|MULTIPOINT)` + geometryTag + groupList + `|(?i:MULTIPOLYGON)` + geometryTag + groupPolygonList + `)`
	kmlNumbers       = `[-+0-9.eE, \t\r\n]+`
	kmlGeometry      = `(?:<coordinates>` + kmlNumbers + `</coordinates>|<kml:coordinates>` + kmlNumbers + `</kml:coordinates>|<gx:coord>` + kmlNumbers + `</gx:coord>)`
	geometryNumber   = `[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?`
)

var (
	leafGroupRE   = regexp.MustCompile(groupNumbers)
	geometryNumRE = regexp.MustCompile(geometryNumber)
	// No horizontal coordinates contain nested or unescaped commas in these records.
	wktTupleRE = regexp.MustCompile(`^` + geometryNumber + `(?:[ \t\r\n]+` + geometryNumber + `){1,3}$`)
	kmlTupleRE = regexp.MustCompile(`^` + geometryNumber + `,` + geometryNumber + `(?:,` + geometryNumber + `)?$`)
	kmlItemRE  = regexp.MustCompile(`[^ \t\r\n]+`)
)

type geometryVertex struct {
	span [2]interval // x then y, in raw record bytes
	key  [2]float64
}

type textGeometry struct {
	vertices []geometryVertex
	// Use the coarsest occurrence of each repeated vertex when drawing a
	// point. Polygon closure must survive e.g. (1 2, ..., 1.00 2.00).
	precision map[[2]float64][2]int
}

// Long geometry records are recognized as a single sensitive span. The classic
// token caps reverse-matcher work even for rings containing thousands of points.
func parseTextGeometry(s string) (Record, bool) {
	if len(s) > 512 {
		return Record{opaque: true}, true
	}
	g := textGeometry{precision: make(map[[2]float64][2]int)}
	geographic := true
	add := func(i, j int, kml bool, expected int) bool {
		t := s[i:j]
		re := wktTupleRE
		if kml {
			re = kmlTupleRE
		}
		if !re.MatchString(t) {
			return false
		}
		indices := geometryNumRE.FindAllStringIndex(t, 5)
		if expected != 0 && len(indices) != expected {
			return false
		}
		var v geometryVertex
		var precision [2]int
		for axis := range 2 {
			start, end := i+indices[axis][0], i+indices[axis][1]
			v.span[axis] = interval{start, end}
			raw := s[start:end]
			value, err := strconv.ParseFloat(raw, 64)
			limit := float64(180 / (axis + 1))
			if err != nil || math.Abs(value) > limit || strings.ContainsAny(raw, "Ee") {
				geographic = false
			}
			v.key[axis] = value
			if _, frac, ok := strings.Cut(raw, "."); ok {
				precision[axis] = len(frac)
			}
		}
		if old, ok := g.precision[v.key]; ok {
			for axis := range 2 {
				precision[axis] = min(old[axis], precision[axis])
			}
		}
		g.precision[v.key] = precision
		g.vertices = append(g.vertices, v)
		return true
	}
	if s[0] == '<' {
		start := strings.IndexByte(s, '>') + 1
		payload := s[start:strings.LastIndexByte(s, '<')]
		if strings.HasPrefix(s, "<gx:coord>") {
			t := strings.TrimSpace(payload)
			begin := start + len(payload) - len(strings.TrimLeft(payload, " \t\r\n"))
			if !add(begin, begin+len(t), false, 3) {
				return Record{}, false
			}
		} else {
			for _, p := range kmlItemRE.FindAllStringIndex(payload, -1) {
				if !add(start+p[0], start+p[1], true, 0) {
					return Record{}, false
				}
			}
		}
	} else {
		header := strings.ToUpper(strings.TrimSpace(s[:strings.IndexByte(s, '(')]))
		expected := 0
		switch {
		case strings.HasSuffix(header, "ZM"):
			expected = 4
		case strings.HasSuffix(header, "Z"), strings.HasSuffix(header, "M"):
			expected = 3
		}
		for _, leaf := range leafGroupRE.FindAllStringIndex(s, -1) {
			origin := leaf[0] + 1
			for value := range strings.SplitSeq(s[origin:leaf[1]-1], ",") {
				left := len(value) - len(strings.TrimLeft(value, " \r\t\n"))
				trim := strings.TrimSpace(value)
				if !add(origin+left, origin+left+len(trim), false, expected) {
					return Record{}, false
				}
				origin += len(value) + 1
			}
		}
	}
	if len(g.vertices) == 0 {
		return Record{}, false
	}
	if !geographic {
		return Record{opaque: true}, true
	}
	return Record{text: s, geometry: &g}, true
}

func (g *textGeometry) render(raw string, seed [32]byte) string {
	var out strings.Builder
	issued := make(map[[2]float64][2]float64)
	used := make(map[[2]float64]bool)
	offset := 0
	for _, v := range g.vertices {
		target, found := issued[v.key]
		if !found {
			// The seed is private to this record. Independent vertices disclose
			// neither the original path nor an invertible common translation.
			var in [48]byte
			copy(in[:], seed[:])
			for axis, x := range v.key {
				binary.BigEndian.PutUint64(in[32+8*axis:], math.Float64bits(x+0))
			}
			draw := sha256.Sum256(in[:])
			for attempt := 0; ; attempt++ {
				for axis, places := range g.precision[v.key] {
					f := float64(binary.BigEndian.Uint64(draw[8*axis:])>>11) / float64(1<<53)
					factor := math.Pow10(min(places, 10))
					target[axis] = math.Round((2*f-1)*(180/float64(axis+1)-1)*factor) / factor
				}
				if target[0] != v.key[0] && target[1] != v.key[1] && !used[target] {
					break
				}
				if attempt == 31 {
					return ""
				}
				draw = sha256.Sum256(draw[:])
			}
			issued[v.key] = target
			used[target] = true
		}
		for axis, p := range v.span {
			out.WriteString(raw[offset:p.start])
			original := raw[p.start:p.end]
			_, frac, dot := strings.Cut(original, ".")
			if original[0] == '+' && target[axis] >= 0 {
				out.WriteByte('+')
			}
			out.WriteString(strconv.FormatFloat(target[axis], 'f', len(frac), 64))
			if dot && frac == "" {
				out.WriteByte('.')
			}
			offset = p.end
		}
	}
	out.WriteString(raw[offset:])
	if out.Len() > 512 {
		return ""
	}
	return out.String()
}
