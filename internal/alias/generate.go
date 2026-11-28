package alias

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"llm-guard/internal/domain"
	"llm-guard/internal/geocoord"
)

// Candidate contains only complete renderings. Register every form together so a
// declined city can never resolve to another city's original.
type Candidate struct {
	Display string
	Forms   map[string]string
}

// Attempts bounds collision resolution and covers both inflection pools.
const Attempts = cityPoolPerClass

func seedFor(key domain.SessionKey, scope string, kind domain.EntityType, canonical string) [32]byte {
	k := key.Reveal()
	h := hmac.New(sha256.New, k[:])
	for _, part := range []string{"enhanced/v1", scope, string(kind), canonical} {
		var prefix [8]byte
		binary.BigEndian.PutUint64(prefix[:], uint64(len(part)))
		h.Write(prefix[:])
		h.Write([]byte(part))
	}
	return [32]byte(h.Sum(nil))
}

// Generate is independent of issued aliases. The caller selects the first
// candidate whose surface forms do not conflict with its private snapshot.
func Generate(key domain.SessionKey, scope string, v domain.Value, before, suffix string, attempt int) (Candidate, bool) {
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
		seed := seedFor(key, scope, kind, source[0])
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
	seed := seedFor(key, scope, kind, original)
	// The counter creates an independent retry candidate for large namespaces.
	if attempt != 0 {
		seed = sha256.Sum256(append(seed[:], byte(attempt)))
	}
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
		display = timezone(original, id)
	case domain.EntityTypeCoordinates:
		display = coordinates(original, seed)
	default:
		return Candidate{}, false
	}
	if display == "" {
		return Candidate{}, false
	}
	forms := map[string]string{display: original}
	if kind == domain.EntityTypeCoordinates {
		if m := decimalPair.FindStringSubmatch(display); m != nil {
			forms[CanonicalPoint(m[1], m[3])] = original
		}
	}
	return Candidate{display, forms}, true
}

var offsetPattern = regexp.MustCompile(`(?i)^(UTC|GMT)?([+-])([0-9]{1,2})(?:(:?)([0-9]{2}))?$`)

func timezone(original string, id uint32) string {
	if len(original) > 16 && original[4] == '-' && original[7] == '-' {
		return timestamp(original, id)
	}
	if m := offsetPattern.FindStringSubmatch(original); m != nil {
		hour := int(id%12) + 1
		sign := "+"
		if id&16 != 0 {
			sign = "-"
		}
		width := len(m[3])
		rest := ""
		if m[5] != "" {
			rest = m[4] + m[5]
		}
		return fmt.Sprintf("%s%s%0*d%s", m[1], sign, width, hour, rest)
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
	return matchCase(string(chars[id%n])+string(chars[(id/n)%n])+end, original)
}

var decimalPair = regexp.MustCompile(`^([+-]?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)(\s*[,;]\s*)([+-]?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)$`)

func timestamp(original string, id uint32) string {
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
	hours := int(id%12) + 1
	if id&16 != 0 {
		hours = -hours
	}
	t := date.In(time.FixedZone("", hours*3600))
	if t.Year() < 0 || t.Year() > 9999 {
		return ""
	}
	return t.Format(body) + fraction + t.Format("-07:00")
}

func coordinates(original string, seed [32]byte) string {
	if m := decimalPair.FindStringSubmatch(original); m != nil {
		// A coarse source precision can round a fresh coordinate back to its
		// original value. Check both axes after formatting before issuing it.
		sourceLat, sourceLon := canonicalDecimal(m[1]), canonicalDecimal(m[3])
		for range Attempts {
			lat := float64(binary.BigEndian.Uint64(seed[:8])>>11)/float64(1<<53)*178 - 89
			lon := float64(binary.BigEndian.Uint64(seed[8:16])>>11)/float64(1<<53)*358 - 179
			y, x := decimalLike(m[1], lat), decimalLike(m[3], lon)
			if canonicalDecimal(y) != sourceLat && canonicalDecimal(x) != sourceLon {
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

// CanonicalPoint gives equivalent JSON number spellings a common lookup key.
// Parsing is decimal string arithmetic: close but distinct coordinates stay distinct.
func CanonicalPoint(lat, lon string) string {
	return canonicalDecimal(lat) + ", " + canonicalDecimal(lon)
}

func canonicalDecimal(s string) string {
	s = strings.TrimSpace(s)
	negative := strings.HasPrefix(s, "-")
	number := strings.TrimPrefix(strings.TrimPrefix(s, "-"), "+")
	exponent := 0
	if i := strings.IndexAny(number, "eE"); i >= 0 {
		n, err := strconv.Atoi(number[i+1:])
		// Bound expansions from untrusted inputs such as 1e-99999999.
		if err != nil || n < -1024 || n > 1024 {
			return s
		}
		exponent = n
		number = number[:i]
	}
	whole, frac, _ := strings.Cut(number, ".")
	digits := whole + frac
	position := len(whole) + exponent
	switch {
	case position <= 0:
		whole, frac = "0", strings.Repeat("0", -position)+digits
	case position >= len(digits):
		whole, frac = digits+strings.Repeat("0", position-len(digits)), ""
	default:
		whole, frac = digits[:position], digits[position:]
	}
	whole = strings.TrimLeft(whole, "0")
	if whole == "" {
		whole = "0"
	}
	frac = strings.TrimRight(frac, "0")
	result := whole
	if frac != "" {
		result += "." + frac
	}
	if negative && result != "0" {
		result = "-" + result
	}
	return result
}
