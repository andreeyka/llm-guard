package alias

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/geocoord"
)

// Candidate contains only complete renderings. Register every form together so a
// declined name can never resolve to another value's original.
type Candidate struct {
	Display string
	Forms   map[string]string
}

// Attempts bounds collision resolution: the caller asks for candidates with
// attempt 0 to Attempts-1 and keeps the first that collides with nothing.
const Attempts = 100

// seedFor depends only on the project key, the kind and the value, like a
// classic marker. A history resent in a later request keeps its upstream
// bytes, so the provider's prompt cache still applies to the unchanged prefix.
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

// request is one value a formatter renders.
type request struct {
	key      domain.SessionKey
	value    domain.Value
	original string
	attempt  int
	params   map[string]string
}

// seed is the retry seed of the request under one kind.
func (r request) seed(kind domain.EntityType, canonical string) [32]byte {
	return retried(seedFor(r.key, kind, canonical), r.attempt)
}

// Formatter renders a fictional value of one kind, or reports that the
// value has no rendering of that kind.
type Formatter func(request) (Candidate, bool)

// formatters is the registry the generator of a rule names.
var formatters = map[catalog.GeneratorID]Formatter{
	catalog.GeneratorUsername:    single(username),
	catalog.GeneratorDomain:      single(domainName),
	catalog.GeneratorEmail:       single(email),
	catalog.GeneratorIPv4:        single(ipv4),
	catalog.GeneratorIPv6:        single(ipv6),
	catalog.GeneratorURI:         single(uri),
	catalog.GeneratorPhone:       single(phone),
	catalog.GeneratorTimezone:    single(timezoneAlias),
	catalog.GeneratorCoordinates: position(coordinatesAlias),
	catalog.GeneratorBBox:        position(bboxAlias),
}

// single registers one display form for the original.
func single(render func(request) string) Formatter {
	return func(r request) (Candidate, bool) {
		display := render(r)
		if display == "" {
			return Candidate{}, false
		}
		return Candidate{display, map[string]string{display: r.original}}, true
	}
}

// position also registers the canonical spelling: a JSON serializer may
// respell the numbers of a decimal alias.
func position(render func(request) string) Formatter {
	return func(r request) (Candidate, bool) {
		display := render(r)
		if display == "" {
			return Candidate{}, false
		}
		forms := map[string]string{display: r.original}
		if r.value.Structure != "" || decimalPair.MatchString(display) {
			forms[geocoord.Canonical(display)] = r.original
		}
		return Candidate{display, forms}, true
	}
}

var nameStems = [...]string{"mira", "lavi", "sela", "rivo", "navi", "vare", "tari", "veli", "rava", "savi", "yali", "nelo"}

// invented is a login-like name: a stem and six hex digits.
func invented(seed [32]byte) string {
	id := binary.BigEndian.Uint32(seed[:4])
	return nameStems[int(seed[4])%len(nameStems)] + fmt.Sprintf("%06x", id&0xffffff)
}

func username(r request) string {
	return invented(r.seed(domain.EntityTypeUsername, r.original))
}

func suffix(r request) string {
	if s := r.params["domain_suffix"]; s != "" {
		return s
	}
	return "example.invalid"
}

// domainName keeps a dotless host dotless, as in user@build01.
func domainName(r request) string {
	name := invented(r.seed(domain.EntityTypeDomainName, r.original))
	if strings.Contains(r.original, ".") {
		name += "." + suffix(r)
	}
	return name
}

func email(r request) string {
	local, host, ok := strings.Cut(r.original, "@")
	if !ok || local == "" || host == "" {
		return ""
	}
	user := invented(retried(seedFor(r.key, domain.EntityTypeUsername, local), r.attempt))
	return user + "@" + invented(retried(seedFor(r.key, domain.EntityTypeDomainName, host), r.attempt)) + "." + suffix(r)
}

// ipv4 draws from the 198.18.0.0/15 benchmarking range.
func ipv4(r request) string {
	if _, err := netip.ParseAddr(r.original); err != nil || !strings.Contains(r.original, ".") {
		return ""
	}
	seed := r.seed(domain.EntityTypeIPAddress, r.original)
	return fmt.Sprintf("198.%d.%d.%d", 18+seed[0]&1, seed[1], 1+int(seed[2])%254)
}

// ipv6 draws from the 2001:db8::/32 documentation range.
func ipv6(r request) string {
	if _, err := netip.ParseAddr(r.original); err != nil || !strings.Contains(r.original, ":") {
		return ""
	}
	seed := r.seed(domain.EntityTypeIPAddress, r.original)
	return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, seed[0], seed[1], seed[2], seed[3], seed[4], seed[5], seed[6], seed[7], seed[8], seed[9], seed[10], seed[11]}).String()
}

// uri replaces the user and the host of a URI and keeps the rest.
func uri(r request) string {
	u, err := url.Parse(r.original)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return ""
	}
	host := domainName(request{key: r.key, original: u.Hostname(), attempt: r.attempt, params: r.params})
	if !strings.Contains(host, ".") {
		host += "." + suffix(r)
	}
	if port := u.Port(); port != "" {
		host += ":" + port
	}
	u.Host = host
	if u.User != nil {
		name := username(request{key: r.key, original: u.User.Username(), attempt: r.attempt})
		if _, has := u.User.Password(); has {
			u.User = url.UserPassword(name, invented(r.seed(domain.EntityTypeSecret, r.original)))
		} else {
			u.User = url.User(name)
		}
	}
	return u.String()
}

// phone keeps the layout and the country code and draws the other digits.
func phone(r request) string {
	digits := 0
	for _, c := range r.original {
		if c >= '0' && c <= '9' {
			digits++
		}
	}
	if digits < 5 {
		return ""
	}
	keep := 0
	if rest, international := strings.CutPrefix(strings.TrimSpace(r.original), "+"); international {
		for _, c := range rest {
			if c < '0' || c > '9' || keep == 3 {
				break
			}
			keep++
		}
		if keep == len(rest) {
			keep = 1
		}
	} else if digits >= 11 {
		keep = 1
	}
	seed := r.seed(domain.EntityTypePhone, r.original)
	var b strings.Builder
	seen := 0
	for _, c := range r.original {
		if c < '0' || c > '9' {
			b.WriteRune(c)
			continue
		}
		if seen < keep {
			b.WriteRune(c)
		} else {
			d := seed[seen%len(seed)] % 10
			if seen == keep && d == 0 {
				d = 1 + seed[(seen+7)%len(seed)]%9
			}
			b.WriteByte('0' + d)
			seed[seen%len(seed)] /= 10
		}
		seen++
	}
	return b.String()
}

func timezoneAlias(r request) string {
	seed := r.seed(domain.EntityTypeTimezone, r.original)
	cycle := retried(seedFor(r.key, domain.EntityTypeTimezone, "utc-offset-cycle"), r.attempt)
	return timezone(r.original, binary.BigEndian.Uint32(seed[:4]), cycle)
}

func coordinatesAlias(r request) string {
	if r.value.Structure == domain.GeoBox {
		return bboxAlias(r)
	}
	return coordinates(r.original, r.seed(domain.EntityTypeCoordinates, r.original))
}

func bboxAlias(r request) string {
	return box(r.original, r.seed(domain.EntityTypeCoordinates, r.original))
}

func matchCase(word, exemplar string) string {
	switch {
	case strings.ToLower(exemplar) == exemplar:
		return strings.ToLower(word)
	case strings.ToUpper(exemplar) == exemplar:
		return strings.ToUpper(word)
	default:
		return word
	}
}

func titleFirst(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	return string(unicode.ToUpper(r)) + strings.ToLower(s[n:])
}
