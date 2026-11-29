package detect

import (
	"regexp"
	"strings"
	"time"
	_ "time/tzdata"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"llm-guard/internal/geocoord"
)

func publicDomainName(raw string) bool {
	host, err := idna.Lookup.ToASCII(strings.ToLower(raw))
	if err != nil || len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
	}
	// Query the root suffix only; private PSL entries like github.io are
	// also valid hosts, and ordinary files such as report.txt are excluded.
	dot := strings.LastIndexByte(host, '.')
	if dot < 0 {
		return false
	}
	tld := host[dot+1:]
	_, icann := publicsuffix.PublicSuffix(tld)
	return icann
}

func ianaTimezone(raw string) bool {
	_, err := time.LoadLocation(raw)
	return strings.Contains(raw, "/") && err == nil
}

func isoOffsetTimestamp(raw string) bool {
	if len(raw) < len("2006-01-02T15:04+00:00") {
		return false
	}
	raw = raw[:10] + "T" + raw[11:]
	layout := "2006-01-02T15:04Z07:00"
	if raw[16] == ':' {
		layout = time.RFC3339Nano
	}
	// A zero offset is the Z reference under another spelling, not a location.
	if strings.HasSuffix(raw, "00:00") {
		return false
	}
	_, err := time.Parse(layout, raw)
	return err == nil
}

// Only these complete URI segments carry public map syntax around a private point.
var mapPairPrefix = regexp.MustCompile(`^(?:` + geocoord.MapPairPattern + `)`)
var plainPairPrefix = regexp.MustCompile(`^(?:` + geocoord.PlainPattern + `)`)
var mapPath = regexp.MustCompile(`^@(` + geocoord.MapPairPattern + `)(?:,[0-9]{1,6}(?:\.[0-9]{1,5})?[zm])?$`)
var mapFragment = regexp.MustCompile(`^map=[0-9]{1,2}(?:\.[0-9]+)?/(` + geocoord.SlippyPairPattern + `)$`)

const precisePair = `[+−-]?[0-9]{1,2}[.,][0-9]{3,15}[\t\p{Zs}]+[+−-]?[0-9]{1,3}[.,][0-9]{3,15}`

var precisePairRE = regexp.MustCompile(`^(?:` + precisePair + `)$`)
var googlePointRE = regexp.MustCompile(geocoord.GooglePointPattern)

func coordinatePair(raw string) bool {
	if _, ok := geocoord.ParseAngles(raw); ok {
		return true
	}
	_, ok := geocoord.ParseRecord(raw)
	return ok
}

func gridCoordinates(raw string) bool {
	_, ok := geocoord.ParseProjectedGrid(raw)
	return ok
}
