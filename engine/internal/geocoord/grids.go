package geocoord

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	gridZone      = `(?:0?[1-9]|[1-5][0-9]|60)`
	gridBand      = `[C-HJ-NP-X]`
	gridSep       = `(?:[ \t]+|[ \t]*,[ \t]*)`
	gridFraction  = `(?:\.[0-9]{1,12})?`
	gridEastUnit  = `(?:[ \t]*(?:m[ \t]*)?E)?`
	gridNorthUnit = `(?:[ \t]*(?:m[ \t]*)?N)?`
	gridUTM       = gridZone + `[ \t]*` + gridBand + gridSep + `[0-9]{6}` + gridFraction + gridEastUnit + gridSep + `[0-9]{1,8}` + gridFraction + gridNorthUnit
	gridSquare    = `[A-HJ-NP-Z][A-HJ-NP-V]`
	gridDigits    = `(?:[0-9]{1,5}[ \t]+[0-9]{1,5}|[0-9]{2,10})`
	gridMGRS      = gridZone + `[ \t]*` + gridBand + `[ \t]*` + gridSquare + `[ \t]*` + gridDigits
	plusAlphabet  = "23456789CFGHJMPQRVWX"
	plusDigit     = `[23456789CFGHJMPQRVWX]`
	plusPattern   = `[23456789CFGHJMPQRVWX0]{8}\+` + plusDigit + `{0,7}`

	// GridPattern locates self-identifying coordinate strings, written as
	// the notations define them: upper-case bands, squares and Plus Code
	// digits. The catalog supplies identifier boundaries.
	GridPattern = `(?:` + gridUTM + `|` + gridMGRS + `|` + plusPattern + `)`

	// ShortPlusPattern identifies local codes only in an explicitly labeled field.
	ShortPlusPattern = "(?:" + plusDigit + `{2}){1,3}\+` + plusDigit + `{2,7}`

	// Geohashes need an explicit field or label: ordinary words can encode cells.
	GeohashPattern = `[0123456789bcdefghjkmnpqrstuvwxyz]{1,12}`
	hashAlphabet   = "0123456789bcdefghjkmnpqrstuvwxyz"
	gridBands      = "CDEFGHJKLMNPQRSTUVWX"
	gridRows       = "ABCDEFGHJKLMNPQRSTUV"
)

// Capture every separator independently so model-facing coordinates retain the
// input's units, case, spacing and component precision.
var gridUTMRE = regexp.MustCompile(`(?i)^(` + gridZone + `)([ \t]*)(` + gridBand + `)(` + gridSep + `)([0-9]{6}` + gridFraction + `)(` + gridEastUnit + `)(` + gridSep + `)([0-9]{1,8}` + gridFraction + `)(` + gridNorthUnit + `)$`)
var gridMGRSRE = regexp.MustCompile(`(?i)^(` + gridZone + `)([ \t]*)(` + gridBand + `)([ \t]*)(` + gridSquare + `)([ \t]*)([0-9]{1,10})(?:([ \t]+)([0-9]{1,5}))?$`)
var gridPlusRE = regexp.MustCompile(`(?i)^` + plusPattern + `$`)
var shortPlusRE = regexp.MustCompile(`(?i)^` + ShortPlusPattern + `$`)
var geohashRE = regexp.MustCompile(`(?i)^` + GeohashPattern + `$`)

// Grid is a parsed coordinate notation. The seed specifies a synthetic point;
// these formats can be masked without using any external geocoding service.
type Grid struct {
	kind   string
	raw    string
	fields []string
}

// ParseProjectedGrid parses standalone formats accepted without a type label.
func ParseProjectedGrid(raw string) (Grid, bool) {
	if m := gridUTMRE.FindStringSubmatch(raw); m != nil {
		e, _ := strconv.ParseFloat(m[5], 64)
		n, _ := strconv.ParseFloat(m[8], 64)
		if e >= 100000 && e < 900000 && n <= 10000000 {
			return Grid{kind: "utm", raw: raw, fields: m}, true
		}
	}
	if m := gridMGRSRE.FindStringSubmatch(raw); m != nil {
		zone, _ := strconv.Atoi(m[1])
		square := strings.ToUpper(m[5])
		validPrecision := len(m[7])%2 == 0
		if m[9] != "" {
			validPrecision = len(m[7]) == len(m[9])
		}
		emptyZone := strings.EqualFold(m[3], "X") && (zone == 32 || zone == 34 || zone == 36)
		if validPrecision && !emptyZone && strings.IndexByte(gridColumns(zone), square[0]) >= 0 {
			return Grid{kind: "mgrs", raw: raw, fields: m}, true
		}
	}
	if gridPlusRE.MatchString(raw) && validFullPlus(strings.ToUpper(raw)) {
		return Grid{kind: "plus", raw: raw}, true
	}
	return Grid{}, false
}

func ParseGrid(raw string) (Grid, bool) {
	if grid, ok := ParseProjectedGrid(raw); ok {
		return grid, true
	}
	if shortPlusRE.MatchString(raw) {
		return Grid{kind: "shortPlus", raw: raw}, true
	}
	if geohashRE.MatchString(raw) {
		return Grid{kind: "geohash", raw: raw}, true
	}
	return Grid{}, false
}

// A full Plus Code has eight prefix characters. The leading pair encodes
// 20-degree cells. Shorter precision uses an even run of trailing zero padding.
func validFullPlus(code string) bool {
	lat := strings.IndexByte(plusAlphabet, code[0])
	lon := strings.IndexByte(plusAlphabet, code[1])
	if lat < 0 || lat >= 9 || lon < 0 || lon >= 18 || len(code) == 10 {
		return false
	}
	if pad := strings.IndexByte(code[:8], '0'); pad >= 0 {
		return len(code) == 9 && pad >= 2 && pad%2 == 0 && strings.Trim(code[pad:8], "0") == ""
	}
	return true
}

func gridColumns(zone int) string {
	return [...]string{"ABCDEFGH", "JKLMNPQR", "STUVWXYZ"}[(zone-1)%3]
}

func gridCase(sample, output string) string {
	if sample != strings.ToUpper(sample) {
		return strings.ToLower(output)
	}
	return output
}

func (g Grid) Render(seed [32]byte) string {
	switch g.kind {
	case "plus", "shortPlus", "geohash":
		// Word-sized alphabets can otherwise issue e.g. "3" as an alias for
		// "7", causing the reply scanner to rewrite ordinary prose numbers.
		if g.kind == "geohash" && len(g.raw) < 5 {
			return ""
		}
		out := []byte(g.raw)
		alphabet := hashAlphabet
		if g.kind != "geohash" {
			alphabet = plusAlphabet
		}
		for i, c := range out {
			digits := alphabet
			if g.kind != "geohash" {
				if c == '+' || c == '0' {
					continue
				}
				if g.kind == "plus" && i == 0 {
					digits = alphabet[:9]
				}
				if g.kind == "plus" && i == 1 {
					digits = alphabet[:18]
				}
			}
			out[i] = digits[int(seed[i])%len(digits)]
		}
		if g.kind == "geohash" && strings.ToLower(g.raw) != g.raw && strings.ToUpper(g.raw) == g.raw {
			return strings.ToUpper(string(out))
		}
		return gridCase(g.raw, string(out))
	case "utm", "mgrs":
		return g.renderMeters(seed)
	}
	return ""
}

func (g Grid) renderMeters(seed [32]byte) string {
	m := g.fields
	zone := 1 + int(seed[0])%60
	band := 1 + int(seed[1])%18 // Interior bands D through W avoid the irregular polar zones.
	if g.kind == "utm" && strings.ContainsAny(strings.ToUpper(m[3]), "NS") {
		// N can denote either the northern hemisphere or its lowest latitude band.
		band = strings.IndexByte(gridBands, 'N')
	}
	// Generate positions around each band's middle and near the zone's central
	// meridian, away from Norway/Svalbard boundaries. Approximate meridional
	// distance is sufficient to keep every generated northing inside its band.
	latitude := -76 + 8*band
	north := latitude*110960 + int(binary.BigEndian.Uint32(seed[2:6])%200001) - 100000
	if latitude < 0 {
		north += 10000000
	}
	east := 450000 + int(binary.BigEndian.Uint32(seed[6:10])%100000)
	z := strconv.Itoa(zone)
	if m[1][0] == '0' && len(z) == 1 {
		z = "0" + z
	}
	header := z + m[2] + gridCase(m[3], gridBands[band:band+1])
	if g.kind == "utm" {
		return header + m[4] + gridMeters(east, m[5], seed[10:22]) + m[6] + m[7] + gridMeters(north, m[8], seed[20:32]) + m[9]
	}
	col := gridColumns(zone)[east/100000-1]
	row := north / 100000
	if zone%2 == 0 {
		row += 5
	}
	square := string([]byte{col, gridRows[row%len(gridRows)]})
	precision := len(m[7]) / 2
	if m[9] != "" {
		precision = len(m[7])
	}
	return header + m[4] + gridCase(m[5], square) + m[6] + fmt.Sprintf("%05d", east%100000)[:precision] + m[8] + fmt.Sprintf("%05d", north%100000)[:precision]
}

func gridMeters(meters int, original string, noise []byte) string {
	integer, fraction, ok := strings.Cut(original, ".")
	s := strconv.Itoa(meters)
	if integer[0] == '0' && len(s) < len(integer) {
		s = strings.Repeat("0", len(integer)-len(s)) + s
	}
	if ok {
		decimals := make([]byte, len(fraction))
		for i := range decimals {
			decimals[i] = '0' + noise[i]%10
		}
		s += "." + string(decimals)
	}
	return s
}
