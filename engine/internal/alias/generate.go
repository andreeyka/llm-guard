package alias

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/geocoord"
)

// Candidate contains only complete renderings. Register every form together so a
// declined city can never resolve to another city's original.
type Candidate struct {
	Display string
	Forms   map[string]string
}

// Attempts bounds collision resolution and covers both inflection pools.
const Attempts = cityPoolPerClass

// seedFor depends only on the project key and the value, like a classic
// marker. A history resent in a later request keeps its upstream bytes, so the
// provider's prompt cache still applies to the unchanged prefix.
func seedFor(key domain.SessionKey, kind domain.EntityType, canonical string) [32]byte {
	k := key.Reveal()
	h := hmac.New(sha256.New, k[:])
	for _, part := range []string{"enhanced/v2", string(kind), canonical} {
		var prefix [8]byte
		binary.BigEndian.PutUint64(prefix[:], uint64(len(part)))
		h.Write(prefix[:])
		h.Write([]byte(part))
	}
	return [32]byte(h.Sum(nil))
}

// Generate is independent of issued aliases. The caller selects the first
// candidate whose surface forms do not conflict with its private snapshot.
func Generate(key domain.SessionKey, v domain.Value, before, suffix string, attempt int) (Candidate, bool) {
	original := v.Original.Reveal()
	if original == "" || v.Category != domain.CategoryPII {
		return Candidate{}, false
	}
	kind := v.Type
	if kind == domain.EntityTypeEmailLocalPart {
		kind = domain.EntityTypeUsername
	}
	if kind == domain.EntityTypeCity {
		source, c, ok := lookupCity(original, before)
		if !ok {
			return Candidate{}, false
		}
		seed := seedFor(key, kind, source[0])
		target := inventedCity((int(seed[0])+attempt)%cityPoolPerClass, source[0] != source[3])
		forms := make(map[string]string, 6)
		first, _ := utf8.DecodeRuneInString(original)
		for i := range source {
			if first < 128 {
				target[i] = transliterate.Replace(target[i])
			}
			target[i] = matchCase(target[i], original)
			from := matchCase(source[i], original)
			forms[target[i]] = from
			forms[strings.ToUpper(target[i])] = strings.ToUpper(from)
			forms[strings.ToLower(target[i])] = strings.ToLower(from)
			proper := source[i]
			if proper == strings.ToUpper(proper) || proper == strings.ToLower(proper) {
				proper = titleFirst(proper)
			}
			forms[titleFirst(target[i])] = proper
		}
		forms[target[c]] = original
		return Candidate{target[c], forms}, true
	}
	seed := retried(seedFor(key, kind, original), attempt)
	id := binary.BigEndian.Uint32(seed[:4])
	var display string
	switch kind {
	case domain.EntityTypeUsername, domain.EntityTypeDomainName:
		stems := [...]string{"mira", "lavi", "sela", "rivo", "navi", "vare", "tari", "veli", "rava", "savi", "yali", "nelo"}
		name := stems[int(seed[4])%len(stems)] + fmt.Sprintf("%06x", id&0xffffff)
		if kind == domain.EntityTypeDomainName && strings.Contains(original, ".") {
			if suffix == "" {
				suffix = "example.invalid"
			}
			name += "." + suffix
		}
		display = name
	case domain.EntityTypeTimezone:
		display = timezone(original, id, retried(seedFor(key, kind, "utc-offset-cycle"), attempt))
	case domain.EntityTypeCoordinates:
		if v.Structure == domain.GeoBox {
			display = box(original, seed)
		} else {
			display = coordinates(original, seed)
		}
	default:
		return Candidate{}, false
	}
	if display == "" {
		return Candidate{}, false
	}
	forms := map[string]string{display: original}
	// A JSON serializer may respell the numbers of a decimal alias.
	if v.Structure != "" || decimalPair.MatchString(display) {
		forms[geocoord.Canonical(display)] = original
	}
	return Candidate{display, forms}, true
}

// The counter creates an independent retry candidate for large namespaces.
func retried(seed [32]byte, attempt int) [32]byte {
	if attempt != 0 {
		seed = sha256.Sum256(append(seed[:], byte(attempt)))
	}
	return seed
}

var offsetPattern = regexp.MustCompile(`(?i)^(UTC|GMT)?([+-])([0-9]{1,2})(?:(:?)([0-9]{2}))?$`)

// Whole-hour UTC offsets in use, from -12 to +14.
const (
	firstOffsetHour = -12
	offsetHours     = 27
)

// shiftOffset replaces a UTC offset given in minutes. The project key selects
// one cycle through all whole-hour offsets, and each offset maps to its
// successor. Every spelling of an offset (UTC+3, GMT+03:00, the +03:00 of a
// timestamp) therefore gets the same replacement, two offsets never share
// one, and none maps to itself. Minutes carry over unchanged.
func shiftOffset(cycle [32]byte, minutes int) (int, bool) {
	hour, rest := minutes/60, minutes%60
	if hour < firstOffsetHour || hour >= firstOffsetHour+offsetHours {
		return 0, false
	}
	var order [offsetHours]int
	for i := range order {
		order[i] = i
	}
	for i := offsetHours - 1; i > 0; i-- {
		j := int(cycle[i]) % (i + 1)
		order[i], order[j] = order[j], order[i]
	}
	at := slices.Index(order[:], hour-firstOffsetHour)
	next := (order[(at+1)%offsetHours] + firstOffsetHour) * 60
	if rest < 0 {
		rest = -rest
	}
	if next < 0 {
		return next - rest, true
	}
	return next + rest, true
}

// Real zones that the invented alphabet below can spell. A replacement must
// not name one: the model would reason about that zone.
var realAbbreviations = map[string]bool{}

func init() {
	for name := range strings.FieldsSeq("BDT BNT BRT BST BTT DST KRT KST LKT LST MDT MMT MST MVT NDT NRT NST NZT SBT SDT SMT SRT SST VLT VST") {
		realAbbreviations[name] = true
	}
}

func timezone(original string, id uint32, cycle [32]byte) string {
	if len(original) > 16 && original[4] == '-' && original[7] == '-' {
		return timestamp(original, cycle)
	}
	if m := offsetPattern.FindStringSubmatch(original); m != nil {
		hours, _ := strconv.Atoi(m[3])
		minutes, _ := strconv.Atoi(m[5])
		source := hours*60 + minutes
		if m[2] == "-" {
			source = -source
		}
		shifted, ok := shiftOffset(cycle, source)
		if !ok {
			return ""
		}
		sign := "+"
		if shifted < 0 {
			sign, shifted = "-", -shifted
		}
		rest := ""
		if m[5] != "" {
			rest = fmt.Sprintf("%s%02d", m[4], shifted%60)
		}
		return fmt.Sprintf("%s%s%0*d%s", m[1], sign, len(m[3]), shifted/60, rest)
	}
	if strings.Contains(original, "/") {
		// Fixed-offset IANA entries also work in strict timezone fields.
		sign := "+"
		if id&16 != 0 {
			sign = "-"
		}
		return fmt.Sprintf("Etc/GMT%s%d", sign, id%12+1)
	}
	alphabet := "BLVRKNSMDZ"
	end := "T"
	if strings.IndexFunc(original, func(r rune) bool { return unicode.In(r, unicode.Cyrillic) }) >= 0 {
		alphabet = "ВЛРКНСМДЖЗ"
		end = "Т"
	}
	chars := []rune(alphabet)
	n := uint32(len(chars))
	for step := range n * n {
		at := (id%(n*n) + step) % (n * n)
		if name := string(chars[at%n]) + string(chars[at/n]) + end; !realAbbreviations[name] {
			return matchCase(name, original)
		}
	}
	return ""
}

var decimalPair = regexp.MustCompile(`^([+-]?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)(\s*[,;]\s*)([+-]?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)$`)

// timestamp keeps the instant and moves it to the replacement of its offset.
func timestamp(original string, cycle [32]byte) string {
	zoneAt := len(original) - 6
	if zoneAt < 16 {
		return ""
	}
	sep := original[10:11]
	if sep != " " && sep != "T" && sep != "t" {
		return ""
	}
	hasSeconds := zoneAt >= 19
	body := "2006-01-02" + sep + "15:04"
	if hasSeconds {
		body += ":05"
	}
	// Keep the original fractional digits even when more than nanoseconds.
	fraction := ""
	if dot := strings.IndexByte(original[11:zoneAt], '.'); dot >= 0 {
		fraction = original[11+dot : zoneAt]
	}
	date, err := time.Parse(body+"Z07:00", original[:zoneAt-len(fraction)]+original[zoneAt:])
	if err != nil {
		return ""
	}
	_, source := date.Zone()
	shifted, ok := shiftOffset(cycle, source/60)
	if !ok {
		return ""
	}
	t := date.In(time.FixedZone("", shifted*60))
	if t.Year() < 0 || t.Year() > 9999 {
		return ""
	}
	return t.Format(body) + fraction + t.Format("-07:00")
}

func coordinates(original string, seed [32]byte) string {
	if m := decimalPair.FindStringSubmatch(original); m != nil {
		// A coarse source precision can round a fresh coordinate back to its
		// original value. Check both axes after formatting before issuing it.
		sourceLat, sourceLon := geocoord.CanonicalDecimal(m[1]), geocoord.CanonicalDecimal(m[3])
		for range Attempts {
			lat := float64(binary.BigEndian.Uint64(seed[:8])>>11)/float64(1<<53)*178 - 89
			lon := float64(binary.BigEndian.Uint64(seed[8:16])>>11)/float64(1<<53)*358 - 179
			y, x := decimalLike(m[1], lat), decimalLike(m[3], lon)
			if geocoord.CanonicalDecimal(y) != sourceLat && geocoord.CanonicalDecimal(x) != sourceLon {
				return y + m[2] + x
			}
			seed = sha256.Sum256(seed[:])
		}
		return ""
	}
	if record, ok := geocoord.ParseRecord(original); ok {
		return record.Render(seed)
	}
	if angles, ok := geocoord.ParseAngles(original); ok {
		return angles.Render(seed)
	}
	if grid, ok := geocoord.ParseGrid(original); ok {
		return grid.Render(seed)
	}
	return ""
}

func decimalLike(original string, value float64) string {
	precision := 0
	if i := strings.IndexAny(original, "eE"); i >= 0 {
		if dot := strings.IndexByte(original[:i], '.'); dot >= 0 {
			precision = i - dot - 1
		}
		// A rounded value such as 89 -> 9e+01 remains in the latitude range;
		// 179 -> 2e+02 would exceed longitude limits.
		for {
			rendered := strconv.FormatFloat(value, original[i], precision, 64)
			if x, err := strconv.ParseFloat(rendered, 64); err == nil && x >= -180 && x <= 180 {
				return rendered
			}
			precision++
		}
	}
	if i := strings.IndexByte(original, '.'); i >= 0 {
		precision = len(original) - i - 1
	}
	s := strconv.FormatFloat(value, 'f', precision, 64)
	if original[0] == '+' && !strings.HasPrefix(s, "-") {
		return "+" + s
	}
	return s
}

func titleFirst(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	return string(unicode.ToUpper(r)) + strings.ToLower(s[n:])
}

// box replaces both corners of a bounding box "south, west; north, east". It
// keeps south below north, west and east in their order (a box may cross the
// antimeridian), and a degenerate extent degenerate.
func box(original string, seed [32]byte) string {
	corners := strings.Split(original, "; ")
	source := geocoord.Numbers(original)
	if len(corners) != 2 || len(source) != 4 {
		return ""
	}
	for range Attempts {
		southWest := coordinates(corners[0], seed)
		northEast := coordinates(corners[1], sha256.Sum256(seed[:]))
		masked := geocoord.Numbers(southWest + ", " + northEast)
		if len(masked) == 4 && keepsOrder(source, masked) {
			return masked[0] + ", " + masked[1] + "; " + masked[2] + ", " + masked[3]
		}
		seed = sha256.Sum256(append(seed[:], 1))
	}
	return ""
}

// keepsOrder compares each axis of the south-west and north-east corners.
// An equal pair in the source is made equal in the replacement.
func keepsOrder(source, masked []string) bool {
	for axis := range 2 {
		order := compareNumbers(source[axis], source[axis+2])
		if order == 0 {
			masked[axis+2] = masked[axis]
		} else if compareNumbers(masked[axis], masked[axis+2]) != order {
			return false
		}
	}
	return true
}

func compareNumbers(a, b string) int {
	x, _ := strconv.ParseFloat(a, 64)
	y, _ := strconv.ParseFloat(b, 64)
	return cmp.Compare(x, y)
}
