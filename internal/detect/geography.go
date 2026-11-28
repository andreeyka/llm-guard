package detect

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"llm-guard/internal/alias"
	"llm-guard/internal/domain"
	"llm-guard/internal/geocoord"
)

// Escape the dictionary once. Prefer longer forms at the same offset so a
// complete place name such as «Москвой» wins over a matching prefix.
var knownCityPattern = func() string {
	forms := alias.KnownCityForms()
	sort.Slice(forms, func(i, j int) bool { return len(forms[i]) > len(forms[j]) })
	for i, form := range forms {
		forms[i] = regexp.QuoteMeta(form)
	}
	return "(?:" + strings.Join(forms, "|") + ")"
}()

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

// Built-in patterns are shared with their parsers and pseudonym renderers.
var catalogPatterns = strings.NewReplacer(
	"{{known_city}}", knownCityPattern,
	"{{geojson_position}}", geocoord.GeoJSONPositionPattern,
	"{{angular_coordinates}}", geocoord.AngularPattern,
	"{{plain_coordinates}}", geocoord.PlainPattern,
	"{{grid_coordinates}}", geocoord.GridPattern,
	"{{iso_coordinates}}", geocoord.ISOPattern,
	"{{coordinate_record}}", geocoord.RecordPattern,
	"{{precise_pair}}", precisePair,
	"{{google_point}}", geocoord.GooglePointPattern,
	"{{geohash}}", geocoord.GeohashPattern,
	"{{short_plus_code}}", geocoord.ShortPlusPattern,
	"{{map_pair}}", geocoord.MapPairPattern,
	"{{slippy_pair}}", geocoord.SlippyPairPattern,
	"{{labeled_angles}}", geocoord.LabeledAnglesPattern,
)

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

// StructuredPolicy applies the same scope and exceptions to a value recognized
// by a protocol parser. All component paths belong to a single reversible value.
type StructuredPolicy struct {
	scope      *compiledScope
	exceptions *exceptions
	rule       domain.RuleID
	kind       domain.EntityType
}

func (e *Engine) StructuredPolicy(id domain.RuleID, kind domain.EntityType) *StructuredPolicy {
	if e == nil {
		return nil
	}
	for i := range e.rules {
		r := &e.rules[i]
		if r.rule.ID == id {
			return &StructuredPolicy{scope: r.scope, exceptions: e.exceptions, rule: id, kind: kind}
		}
	}
	return nil
}

func (p *StructuredPolicy) allows(endpoint string, paths, values []string, budget *domain.WorkBudget) (bool, error) {
	if p.scope != nil {
		for _, path := range paths {
			if !p.scope.matches(FieldContext{Endpoint: endpoint, Path: path}) {
				return false, nil
			}
		}
	}
	if p.exceptions != nil {
		f := candidate{finding: domain.Finding{Type: p.kind, RuleID: p.rule, Action: domain.Enforce}}
		for _, value := range values {
			kept, err := p.exceptions.filter(value, p.rule, []candidate{f}, budget)
			if err != nil || len(kept) == 0 {
				return false, err
			}
		}
	}
	return true, nil
}

func (p *StructuredPolicy) AllowsPoint(endpoint string, paths []string, point [2]string, budget *domain.WorkBudget) (bool, error) {
	if p == nil {
		return false, nil
	}
	if p.scope == nil && p.exceptions == nil {
		return true, nil
	}
	return p.allows(endpoint, paths, []string{point[0] + ", " + point[1], point[0], point[1]}, budget)
}

func (p *StructuredPolicy) AllowsBox(endpoint, path string, values []string, budget *domain.WorkBudget) (bool, error) {
	if p == nil || len(values) != 4 && len(values) != 6 {
		return false, nil
	}
	if p.scope == nil && p.exceptions == nil {
		return true, nil
	}
	var paths []string
	parts := []string{strings.Join(values, ",")}
	for i, raw := range values {
		if i%(len(values)/2) != 2 {
			paths = append(paths, path+"/"+strconv.Itoa(i))
			parts = append(parts, raw)
		}
	}
	return p.allows(endpoint, paths, parts, budget)
}
