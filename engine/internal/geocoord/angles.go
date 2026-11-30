// Package geocoord parses and renders coordinate notation without external
// lookups. All offsets in an Angles value refer to the original spelling.
package geocoord

import (
	"crypto/sha256"
	"encoding/binary"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	hspace = `[\t\p{Zs}]`
	ws     = hspace + `*`
	// Latin hemispheres are capital letters; the Russian designators are
	// abbreviated words and match in either case.
	hem     = `(?:[NSEW]|(?i:[СЮ]\.?\s*Ш\.?|[ВЗ]\.?\s*Д\.?))`
	sign    = `[+−-]?`
	frac    = `(?:[.,][0-9]{1,15})?`
	deg     = sign + `[0-9]{1,3}`
	minsec  = `[0-9]{1,2}`
	degUnit = `(?:[°º˚]|deg|d)`
	// searchDegUnit is the degree unit a search accepts. A bare "d" (55d45m)
	// turns every hexadecimal string of code and logs into a candidate, so
	// only the parser reads it.
	searchDegUnit = `(?:[°º˚]|deg)`
	minUnit       = `[′’'m]`
	secUnit       = `(?:['′]{2}|[″”"s])`
	componentSep  = `(?:` + ws + `:` + ws + `|` + hspace + `+)`
	spaced        = deg + componentSep + minsec + `(?:` + componentSep + minsec + `)?` + frac
	pairSep       = `(?:` + ws + `[,;]` + ws + `|` + hspace + `+)`
	optionalSep   = `(?:` + pairSep + `)?`
	// PlainPattern is intended for labeled values such as "GPS: 55, 37".
	PlainPattern = deg + frac + pairSep + deg + frac
	isoFrac      = `(?:\.[0-9]{1,15})?`
	isoLatitude  = `[+-](?:[0-9]{6}|[0-9]{4}|[0-9]{2})` + isoFrac
	isoLongitude = `[+-](?:[0-9]{7}|[0-9]{5}|[0-9]{3})` + isoFrac
	isoAltitude  = `(?:[+-][0-9]{1,8}` + isoFrac + `)?`
	// ISOPattern recognizes the widely used compact ISO 6709 string with /
	// terminator, optionally containing a signed altitude after longitude.
	ISOPattern = isoLatitude + isoLongitude + isoAltitude + `/`
)

// markedAngle is an angle with explicit units. Longest alternatives go
// first; the regex scanner is leftmost-first.
func markedAngle(unit string) string {
	return deg + `(?:` + ws + unit + ws + minsec + ws + minUnit + ws + minsec + frac + ws + secUnit + `|` + ws + unit + ws + minsec + frac + ws + minUnit + `|` + frac + ws + unit + `)`
}

func anyAngle(unit string) string {
	return `(?:` + markedAngle(unit) + `|` + spaced + `|` + deg + frac + `)`
}

func angularPair(unit string) string {
	angle, marked := anyAngle(unit), markedAngle(unit)
	return `(?:` + hem + ws + angle + optionalSep + hem + ws + angle + `|` + angle + ws + hem + optionalSep + angle + ws + hem + `|` + marked + pairSep + marked + `)`
}

var (
	// AngularPattern requires explicit hemispheres or units. It is case
	// sensitive by itself: N, S, E, W and the units deg, m, s are matched as
	// written, the Russian designators in any case. A form with a hemisphere
	// on one axis only is deliberately excluded because the unmarked axis
	// order is ambiguous.
	AngularPattern = angularPair(searchDegUnit)
	directionRE    = regexp.MustCompile(`(?i)(?:^` + hem + `|` + hem + `$)`)
	numberRE       = regexp.MustCompile(sign + `[0-9]+(?:[.,][0-9]+)?`)
	axisRE         = regexp.MustCompile(`(?i)^(?:` + anyAngle(degUnit) + `)$`)
	isoRE          = regexp.MustCompile(`^(` + isoLatitude + `)(` + isoLongitude + `)` + isoAltitude + `/$`)
)

type interval struct{ start, end int }
type axis struct {
	numbers    []interval // degrees, then optional minutes, then optional seconds
	hemisphere interval
	longitude  bool
	compact    bool // fixed-width ISO 6709
}

// Angles remembers numeric and cardinal fields; all other bytes, including
// ISO altitudes and separator punctuation, survive rendering unchanged.
type Angles struct {
	text string
	axes [2]axis
}

// ParseAngles parses exactly one horizontal angular coordinate pair.
func ParseAngles(text string) (Angles, bool) {
	if len(text) == 0 || len(text) > 320 {
		return Angles{}, false
	}
	if text[0] == '[' {
		return parsePosition(text)
	}
	if point, ok := parseLabeled(text); ok {
		return point, true
	}
	if m := isoRE.FindStringSubmatchIndex(text); m != nil {
		return parseISO(text, m)
	}
	// Try explicit separators first: numeric components can themselves contain
	// spaces or decimal commas. Only a split with two complete axes succeeds.
	for i, r := range text {
		if r != ',' && r != ';' {
			continue
		}
		if p, ok := splitAt(text, i, i+1); ok {
			return p, true
		}
	}
	for i, r := range text {
		if r == '\t' || unicode.Is(unicode.Zs, r) {
			if p, ok := splitAt(text, i, i+utf8.RuneLen(r)); ok {
				return p, true
			}
		}
	}
	// GPS receivers sometimes concatenate units, as in N55.75E037.61.
	for i, r := range text {
		if i > 0 && (unicode.IsLetter(r) || r >= '0' && r <= '9') {
			if p, ok := splitAt(text, i, i); ok {
				return p, true
			}
		}
	}
	return Angles{}, false
}

func splitAt(text string, leftEnd, rightStart int) (Angles, bool) {
	left := strings.TrimRightFunc(text[:leftEnd], unicode.IsSpace)
	right := strings.TrimLeftFunc(text[rightStart:], unicode.IsSpace)
	if left == "" || right == "" {
		return Angles{}, false
	}
	a, ok := parseAxis(left, 0)
	if !ok {
		return Angles{}, false
	}
	b, ok := parseAxis(right, len(text)-len(right))
	if !ok {
		return Angles{}, false
	}
	hasHem := a.hemisphere.end != 0
	if hasHem != (b.hemisphere.end != 0) {
		return Angles{}, false
	}
	if hasHem {
		if a.longitude == b.longitude {
			return Angles{}, false
		}
	} else {
		// Mere adjacent digit substrings do not make a pair.
		if leftEnd == rightStart {
			return Angles{}, false
		}
		b.longitude = true
	}
	if !validAxis(text, a) || !validAxis(text, b) {
		return Angles{}, false
	}
	return Angles{text, [2]axis{a, b}}, true
}

func parseAxis(raw string, offset int) (axis, bool) {
	var a axis
	s := raw
	if i := directionRE.FindStringIndex(raw); i != nil && !axisRE.MatchString(raw) {
		a.hemisphere = interval{offset + i[0], offset + i[1]}
		dir, _ := utf8.DecodeRuneInString(strings.ToUpper(raw[i[0]:i[1]]))
		a.longitude = strings.ContainsRune("EWВЗ", dir)
		if i[0] == 0 {
			s = strings.TrimLeftFunc(raw[i[1]:], unicode.IsSpace)
			offset += len(raw) - len(s)
		} else {
			s = strings.TrimRightFunc(raw[:i[0]], unicode.IsSpace)
		}
		if s != "" && (s[0] == '+' || s[0] == '-' || strings.HasPrefix(s, "−")) {
			if (s[0] != '+') != strings.ContainsRune("SWЮЗ", dir) {
				return axis{}, false
			}
		}
	}
	if !axisRE.MatchString(s) {
		return axis{}, false
	}
	for _, m := range numberRE.FindAllStringIndex(s, 4) {
		a.numbers = append(a.numbers, interval{offset + m[0], offset + m[1]})
	}
	return a, len(a.numbers) >= 1 && len(a.numbers) <= 3
}

func parseISO(text string, m []int) (Angles, bool) {
	p := Angles{text: text}
	for i := range p.axes {
		start, end := m[2+2*i], m[3+2*i]
		digits := strings.SplitN(text[start+1:end], ".", 2)[0]
		count := 1 + (len(digits)-(2+i))/2
		a := axis{longitude: i == 1, compact: true}
		at := start + 1 + 2 + i
		a.numbers = append(a.numbers, interval{start, at})
		for range count - 1 {
			a.numbers = append(a.numbers, interval{at, at + 2})
			at += 2
		}
		a.numbers[count-1].end = end
		if !validAxis(text, a) {
			return Angles{}, false
		}
		p.axes[i] = a
	}
	if len(p.axes[0].numbers) != len(p.axes[1].numbers) {
		return Angles{}, false
	}
	return p, true
}

func validAxis(s string, a axis) bool {
	limit := 90
	if a.longitude {
		limit = 180
	}
	atPole := false
	for i, n := range a.numbers {
		field := strings.TrimLeft(s[n.start:n.end], "+−-")
		whole, frac, hasFrac := strings.Cut(strings.ReplaceAll(field, ",", "."), ".")
		x, err := strconv.Atoi(whole)
		if err != nil || (hasFrac && i != len(a.numbers)-1) {
			return false
		}
		nonzeroFrac := strings.Trim(frac, "0") != ""
		if i == 0 {
			if x > limit || x == limit && nonzeroFrac {
				return false
			}
			atPole = x == limit
		} else if x >= 60 || atPole && (x != 0 || nonzeroFrac) {
			return false
		}
	}
	return true
}

type replacement struct {
	interval
	text string
}

// Render draws a new valid horizontal position from the supplied deterministic
// seed, retaining precision, unit glyphs, axis order, casing and padding.
func (p Angles) Render(seed [32]byte) string {
	if p.text == "" {
		return ""
	}
	var changes []replacement
	for idx, a := range p.axes {
		seed[31] ^= byte(idx)
		digest := sha256.Sum256(seed[:])
		negative := digest[0]&1 != 0
		for i, n := range a.numbers {
			original := p.text[n.start:n.end]
			if strings.ContainsAny(original, "eE") {
				changes = append(changes, replacement{n, scientificDegrees(original, digest)})
				continue
			}
			bare := strings.TrimLeft(original, "+−-")
			sep := strings.IndexAny(bare, ",.")
			width := len(bare)
			if sep >= 0 {
				width = sep
			}
			limit := 60
			if i == 0 {
				limit = 90
				if a.longitude {
					limit = 180
				}
			}
			value := int(binary.BigEndian.Uint16(digest[2+2*i:])) % limit
			if i == 0 {
				old, _ := strconv.Atoi(bare[:width])
				if old == value {
					value = (value + 1) % limit
				}
			}
			draw := strconv.Itoa(value)
			if (a.compact || width > 1 && bare[0] == '0') && len(draw) < width {
				draw = strings.Repeat("0", width-len(draw)) + draw
			}
			if sep >= 0 {
				draw += bare[sep : sep+1]
				for j := sep + 1; j < len(bare); j++ {
					draw += string('0' + digest[8+j-sep]%10)
				}
			}
			if i == 0 && (a.hemisphere.end == 0 || original != bare) {
				switch {
				case negative && strings.HasPrefix(original, "−"):
					draw = "−" + draw
				case negative:
					draw = "-" + draw
				case a.compact || strings.HasPrefix(original, "+") || a.hemisphere.end != 0:
					draw = "+" + draw
				}
			}
			changes = append(changes, replacement{n, draw})
		}
		if n := a.hemisphere; n.end != 0 {
			name := p.text[n.start:n.end]
			r, size := utf8.DecodeRuneInString(name)
			pair := "NS"
			if a.longitude {
				pair = "EW"
			}
			if unicode.In(r, unicode.Cyrillic) {
				pair = "СЮ"
				if a.longitude {
					pair = "ВЗ"
				}
			}
			runes := []rune(pair)
			next := runes[0]
			if negative {
				next = runes[1]
			}
			if unicode.IsLower(r) {
				next = unicode.ToLower(next)
			}
			changes = append(changes, replacement{n, string(next) + name[size:]})
		}
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].start < changes[j].start })
	var out strings.Builder
	at := 0
	for _, c := range changes {
		out.WriteString(p.text[at:c.start])
		out.WriteString(c.text)
		at = c.end
	}
	out.WriteString(p.text[at:])
	return out.String()
}
