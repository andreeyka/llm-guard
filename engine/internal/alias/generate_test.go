package alias

import (
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/geocoord"
)

// builtin compiles the built-in rules with every rule that can alias in alias mode.
func builtin(t testing.TB) (*Set, catalog.Catalog) {
	t.Helper()
	c, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range c.Rules {
		if r.AcceptsMaskMode(catalog.MaskAlias) {
			c.Rules[i] = r.WithMaskMode(catalog.MaskAlias)
		}
	}
	set, err := Compile(c.Rules)
	if err != nil {
		t.Fatal(err)
	}
	return set, c
}

// generate renders the first candidate of a value of a built-in rule.
func generate(t testing.TB, key domain.SessionKey, rule domain.RuleID, kind domain.EntityType, text, before string) (Candidate, bool) {
	t.Helper()
	set, _ := builtin(t)
	raw, _ := domain.NewSecretText(text)
	return set.Generate(key, domain.Value{Rule: rule, Type: kind, Category: domain.CategoryPII, Original: raw}, before, 0)
}

func TestRegistryCoversEveryGenerator(t *testing.T) {
	if got, want := slices.Sorted(maps.Keys(formatters)), slices.Sorted(slices.Values(catalog.Generators())); !slices.Equal(got, want) {
		t.Fatalf("registry %v, catalog %v", got, want)
	}
}

func TestCityPoolAndCases(t *testing.T) {
	_, c := builtin(t)
	pool := c.Datasets["city_aliases"].Table()
	names := map[string]bool{}
	for i := range pool.Len() {
		names[pool.Entry(i)[0]] = true
	}
	if len(names) != 200 {
		t.Fatalf("got %d names", len(names))
	}
	key := domain.NewSessionKey([32]byte{})
	first, ok := generate(t, key, "city_label", domain.EntityTypeCity, "Москве", "в ")
	if !ok || first.Forms[first.Display] != "Москве" || len(first.Forms) < 5 {
		t.Fatalf("bad variants: %v", first)
	}
	second, _ := generate(t, key, "city_label", domain.EntityTypeCity, "Москвы", "из ")
	if second.Forms[first.Display] != "Москве" || second.Forms[second.Display] != "Москвы" {
		t.Fatal("did not derive same city")
	}
}

// A replacement keeps apart every pair of forms the source keeps apart, so
// a feminine name, whose accusative differs, never gets a masculine one.
func TestPoolKeepsFormsApart(t *testing.T) {
	_, c := builtin(t)
	cities := c.Datasets["cities"].Table()
	key := domain.NewSessionKey([32]byte{9})
	for _, source := range []string{"Москва", "Ярославль", "Казань", "Сочи", "Нижний Новгород"} {
		forms, _ := cities.Paradigm(source)
		for attempt := range Attempts {
			raw, _ := domain.NewSecretText(source)
			set, _ := builtin(t)
			got, ok := set.Generate(key, domain.Value{Rule: "city_label", Type: domain.EntityTypeCity, Original: raw}, "", attempt)
			if !ok {
				t.Fatalf("%s: no alias", source)
			}
			restored := map[string]string{}
			for alias, original := range got.Forms {
				if prior, seen := restored[strings.ToLower(alias)]; seen && !strings.EqualFold(prior, original) {
					t.Fatalf("%s: %q restores to %q and %q", source, alias, prior, original)
				}
				restored[strings.ToLower(alias)] = original
			}
			for _, form := range forms {
				if !slices.ContainsFunc(slices.Collect(maps.Values(got.Forms)), func(o string) bool { return strings.EqualFold(o, form) }) {
					t.Fatalf("%s: form %q cannot be restored: %v", source, form, got.Forms)
				}
			}
			if attempt > 3 {
				break
			}
		}
	}
}

// A lexicon finding carries its entry and slot: no lookup decides them.
func TestLexemeChoosesTheEntry(t *testing.T) {
	set, c := builtin(t)
	cities := c.Datasets["cities"].Table()
	lexeme, ok := cities.Lookup("Самаре")
	if !ok {
		t.Fatal("missing form")
	}
	raw, _ := domain.NewSecretText("САМАРЕ")
	got, ok := set.Generate(domain.NewSessionKey([32]byte{1}), domain.Value{Rule: "city_dictionary", Type: domain.EntityTypeCity, Original: raw, Lexeme: lexeme}, "", 0)
	if !ok || got.Forms[got.Display] != "САМАРЕ" || got.Display != strings.ToUpper(got.Display) {
		t.Fatalf("got %#v", got)
	}
	if !slices.Contains(slices.Collect(maps.Values(got.Forms)), "Самара") {
		t.Fatalf("nominative missing: %v", got.Forms)
	}
}

func TestFormats(t *testing.T) {
	key := domain.NewSessionKey([32]byte{})
	for _, s := range []struct {
		rule        domain.RuleID
		kind        domain.EntityType
		text, shape string
	}{
		{"coordinates_decimal", "coordinates", "55.750, 37.6", ", "}, {"coordinates_decimal", "coordinates", "0, 0", ", "},
		{"coordinates_dms", "coordinates", "55°45′10″N 37°36′50″E", "°"},
		{"bare_domain", "domain_name", "internal.ru", ".example.invalid"}, {"timezone_iana", "timezone", "Europe/Moscow", "/"},
		{"timezone_label", "timezone", "UTC+03:00", ":"}, {"ipv4_address", "ip_address", "10.1.2.3", "198.1"},
		{"ipv6", "ip_address", "fe80::1", "2001:db8:"}, {"phone_e164", "phone", "+7 (912) 345-67-89", "+"},
		{"username", "username", "ivan.petrov", ""},
	} {
		t.Run(s.text, func(t *testing.T) {
			c, ok := generate(t, key, s.rule, s.kind, s.text, "")
			if !ok || c.Display == s.text || !strings.Contains(c.Display, s.shape) || c.Forms[c.Display] != s.text {
				t.Errorf("bad generated representation: %#v", c)
			}
		})
	}
}

func TestPhoneAliasesChangeCountry(t *testing.T) {
	key := domain.NewSessionKey([32]byte{})
	international := regexp.MustCompile(`^\+[1-9][0-9]{7,14}$`)
	for _, tc := range []struct {
		rule           domain.RuleID
		input, country string
	}{
		{"phone_domestic_trunk", "8 (495) 234-56-78", "+7"},
		{"phone_formatted_ten_digit", "(415) 555-2671", "+1"},
		{"phone_local_nine_digit", "612 345 678", "+34"},
		{"phone_local_nine_digit", "0034 612345678", "+34"},
		{"phone_e164", "+442079460958", "+44"},
		{"phone_e164", "+33 1 42 68 53 00", "+33"},
	} {
		c, ok := generate(t, key, tc.rule, "phone", tc.input, "")
		if !ok || !international.MatchString(c.Display) || strings.HasPrefix(c.Display, tc.country) || c.Forms[c.Display] != tc.input {
			t.Errorf("%s: invalid foreign alias %#v", tc.input, c)
		}
	}
}

func TestGeneratorsKeepTheirRanges(t *testing.T) {
	r := func(text string, params map[string]string) request {
		return request{key: domain.NewSessionKey([32]byte{5}), original: text, params: params}
	}
	if a := netip.MustParseAddr(ipv4(r("192.168.1.10", nil))); !netip.MustParsePrefix("198.18.0.0/15").Contains(a) {
		t.Fatalf("ipv4 %s", a)
	}
	if a := netip.MustParseAddr(ipv6(r("2a00:1450::1", nil))); !netip.MustParsePrefix("2001:db8::/32").Contains(a) {
		t.Fatalf("ipv6 %s", a)
	}
	if got := email(r("ivan@corp.ru", map[string]string{"domain_suffix": "corp.test"})); !strings.HasSuffix(got, ".corp.test") || !strings.Contains(got, "@") {
		t.Fatalf("email %q", got)
	}
	got := uri(r("https://admin:pw@db.internal:8443/path?q=1", nil))
	if !strings.HasPrefix(got, "https://") || !strings.HasSuffix(got, ":8443/path?q=1") || strings.Contains(got, "admin") || strings.Contains(got, "db.internal") {
		t.Fatalf("uri %q", got)
	}
	if ipv4(r("not an address", nil)) != "" || uri(r("relative/path", nil)) != "" {
		t.Fatal("rendered a value of another kind")
	}
}

// A rule without a source for a type renders nothing: the caller uses a marker.
func TestNoSourceNoAlias(t *testing.T) {
	if _, ok := generate(t, domain.SessionKey{}, "credit_card", domain.EntityTypeBankCard, "4111111111111111", ""); ok {
		t.Fatal("aliased a rule without a source")
	}
	var none *Set
	if none.Mode("x") != catalog.MaskToken || !none.TokensOnly() {
		t.Fatal("a nil set masks with markers")
	}
}

func TestDecimalPointChangesBothRoundedAxes(t *testing.T) {
	// A zero seed draws -89,-179, exactly matching the latitude here.
	got := coordinates("-89, 0", [32]byte{})
	axes := strings.Split(got, ", ")
	if len(axes) != 2 || axes[0] == "-89" || axes[1] == "0" {
		t.Fatalf("a rounded axis exposed the source: %q", got)
	}
}

func TestCompoundCityCapitalizationAfterDeclension(t *testing.T) {
	c, _ := generate(t, domain.SessionKey{}, "city_label", domain.EntityTypeCity, "нижнем новгороде", "в ")
	for _, source := range c.Forms {
		if source == "Нижнего Новгорода" {
			return
		}
	}
	t.Fatal("missing capitalized genitive of both parts")
}

func zoneAlias(t *testing.T, key domain.SessionKey, text string) string {
	t.Helper()
	c, ok := generate(t, key, "timezone_label", domain.EntityTypeTimezone, text, "")
	if !ok || c.Forms[c.Display] != text {
		t.Fatalf("no alias for %q: %#v", text, c)
	}
	return c.Display
}

// Every spelling of one offset gets the same replacement, so a label and the
// timestamps next to it still describe the same zone.
func TestOffsetSpellingsShareReplacement(t *testing.T) {
	key := domain.NewSessionKey([32]byte{7})
	label := zoneAlias(t, key, "UTC+3")
	offset := strings.TrimPrefix(label, "UTC")
	if offset == "+3" || len(offset) < 2 {
		t.Fatalf("offset kept: %q", label)
	}
	hours, err := strconv.Atoi(offset)
	if err != nil {
		t.Fatal(label)
	}
	suffix := fmt.Sprintf("%+03d:00", hours)
	if got := zoneAlias(t, key, "GMT+03:00"); got != "GMT"+suffix {
		t.Fatalf("label %q and %q disagree", label, got)
	}
	for _, source := range []string{"2026-11-28T12:00:00+03:00", "2026-11-28 13:30+03:00", "2026-11-28t23:59:59.123456+03:00"} {
		got := zoneAlias(t, key, source)
		if !strings.HasSuffix(got, suffix) {
			t.Fatalf("%q became %q, want offset %s", source, got, suffix)
		}
		layout := "2006-01-02T15:04:05.999999999Z07:00"
		if len(source) == len("2026-11-28 13:30+03:00") {
			layout = "2006-01-02T15:04Z07:00"
		}
		normal := func(s string) time.Time {
			at, err := time.Parse(layout, s[:10]+"T"+s[11:])
			if err != nil {
				t.Fatal(s, err)
			}
			return at
		}
		if !normal(got).Equal(normal(source)) {
			t.Fatalf("%q moved the instant: %q", source, got)
		}
	}
	if got := zoneAlias(t, key, "UTC+05:30"); !strings.HasSuffix(got, ":30") {
		t.Fatalf("minutes lost: %q", got)
	}
}

func TestOffsetReplacementIsACycle(t *testing.T) {
	for _, first := range []byte{0, 1, 200} {
		cycle := seedFor(domain.NewSessionKey([32]byte{first}), domain.EntityTypeTimezone, "utc-offset-cycle")
		seen := make(map[int]bool)
		for hour := firstOffsetHour; hour < firstOffsetHour+offsetHours; hour++ {
			got, ok := shiftOffset(cycle, hour*60)
			if !ok || got == hour*60 || got%60 != 0 || got/60 < firstOffsetHour || got/60 >= firstOffsetHour+offsetHours || seen[got] {
				t.Fatalf("offset %d became %d", hour, got)
			}
			seen[got] = true
		}
	}
	if _, ok := shiftOffset([32]byte{}, 15*60); ok {
		t.Fatal("accepted an offset outside the range")
	}
}

func TestInventedAbbreviationIsNotARealZone(t *testing.T) {
	for id := range uint32(200) {
		got := timezone("MSK", id, [32]byte{})
		if len(got) != 3 || got == "MSK" || realAbbreviations[got] {
			t.Fatalf("id %d produced %q", id, got)
		}
		if got := timezone("мск", id, [32]byte{}); got != strings.ToLower(got) || len([]rune(got)) != 3 {
			t.Fatalf("id %d produced %q", id, got)
		}
	}
}

func structureAlias(t *testing.T, kind domain.Structure, text string) Candidate {
	t.Helper()
	set, _ := builtin(t)
	rule := domain.RuleID("coordinates_point")
	if kind == domain.GeoBox {
		rule = "coordinates_bbox"
	}
	raw, _ := domain.NewSecretText(text)
	c, ok := set.Generate(domain.NewSessionKey([32]byte{3}), domain.Value{Rule: rule, Type: domain.EntityTypeCoordinates, Category: domain.CategoryPII, Original: raw, Structure: kind}, "", 0)
	if !ok || c.Forms[c.Display] != text {
		t.Fatalf("no alias for %q: %#v", text, c)
	}
	return c
}

func TestBoxKeepsCornerOrder(t *testing.T) {
	for _, source := range []string{"55.5, 37.3; 55.9, 37.9", "10, 170; 20, -170", "1.5, 2.5; 1.5, 2.5"} {
		got := structureAlias(t, domain.GeoBox, source).Display
		want, have := strings.Split(source, "; "), strings.Split(got, "; ")
		if len(have) != 2 || got == source {
			t.Fatalf("%q became %q", source, got)
		}
		for axis := range 2 {
			a, b := strings.Split(want[0], ", ")[axis], strings.Split(want[1], ", ")[axis]
			x, y := strings.Split(have[0], ", ")[axis], strings.Split(have[1], ", ")[axis]
			if compareNumbers(a, b) != compareNumbers(x, y) {
				t.Fatalf("%q became %q: axis %d order changed", source, got, axis)
			}
		}
	}
}

// A structure alias is also found under the spelling a JSON encoder gives it.
func TestStructureAliasHasCanonicalForm(t *testing.T) {
	c := structureAlias(t, domain.GeoPoint, "55.750, 37.600")
	canonical := geocoord.Canonical(c.Display)
	if c.Forms[canonical] != "55.750, 37.600" {
		t.Fatalf("canonical form %q missing from %v", canonical, c.Forms)
	}
}
