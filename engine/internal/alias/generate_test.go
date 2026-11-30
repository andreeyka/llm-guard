package alias

import (
	"fmt"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/geocoord"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCityPoolAndCases(t *testing.T) {
	names := make(map[string]bool)
	for _, gender := range []bool{false, true} {
		for i := 0; i < cityPoolPerClass; i++ {
			name := inventedCity(i, gender)[0]
			if names[name] {
				t.Fatalf("repeated %q", name)
			}
			names[name] = true
		}
	}
	if len(names) != 200 {
		t.Fatalf("got %d names", len(names))
	}
	key := domain.NewSessionKey([32]byte{})
	source, _ := domain.NewSecretText("Москве")
	v := domain.Value{Original: source, Type: "city", Category: domain.CategoryPII}
	c, ok := Generate(key, v, "в ", "", 0)
	if !ok || c.Forms[c.Display] != "Москве" || len(c.Forms) < 5 {
		t.Fatalf("bad variants: %v", c)
	}
	v.Original, _ = domain.NewSecretText("Москвы")
	d, _ := Generate(key, v, "из ", "", 0)
	if d.Forms[c.Display] != "Москве" || d.Forms[d.Display] != "Москвы" {
		t.Fatal("did not derive same city")
	}
}

func TestFormats(t *testing.T) {
	key := domain.NewSessionKey([32]byte{})
	for _, s := range []struct {
		kind        domain.EntityType
		text, shape string
	}{
		{"coordinates", "55.750, 37.6", ", "}, {"coordinates", "0, 0", ", "}, {"coordinates", "55°45′10″N 37°36′50″E", "°"},
		{"domain_name", "internal.ru", ".example.invalid"}, {"timezone", "Europe/Moscow", "/"}, {"timezone", "UTC+03:00", ":"},
	} {
		t.Run(s.text, func(t *testing.T) {
			raw, _ := domain.NewSecretText(s.text)
			c, ok := Generate(key, domain.Value{Type: s.kind, Category: domain.CategoryPII, Original: raw}, "", "", 0)
			if !ok || c.Display == s.text || !strings.Contains(c.Display, s.shape) || c.Forms[c.Display] != s.text {
				t.Errorf("bad generated representation: %#v", c)
			}
		})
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
	original, _ := domain.NewSecretText("нижнем новгороде")
	c, _ := Generate(domain.SessionKey{}, domain.Value{Type: domain.EntityTypeCity, Category: domain.CategoryPII, Original: original}, "в ", "", 0)
	for _, source := range c.Forms {
		if source == "Нижнего Новгорода" {
			return
		}
	}
	t.Fatal("missing capitalized genitive of both parts")
}

func timezoneAlias(t *testing.T, key domain.SessionKey, text string) string {
	t.Helper()
	raw, _ := domain.NewSecretText(text)
	c, ok := Generate(key, domain.Value{Type: domain.EntityTypeTimezone, Category: domain.CategoryPII, Original: raw}, "", "", 0)
	if !ok || c.Forms[c.Display] != text {
		t.Fatalf("no alias for %q: %#v", text, c)
	}
	return c.Display
}

// Every spelling of one offset gets the same replacement, so a label and the
// timestamps next to it still describe the same zone.
func TestOffsetSpellingsShareReplacement(t *testing.T) {
	key := domain.NewSessionKey([32]byte{7})
	label := timezoneAlias(t, key, "UTC+3")
	offset := strings.TrimPrefix(label, "UTC")
	if offset == "+3" || len(offset) < 2 {
		t.Fatalf("offset kept: %q", label)
	}
	hours, err := strconv.Atoi(offset)
	if err != nil {
		t.Fatal(label)
	}
	suffix := fmt.Sprintf("%+03d:00", hours)
	if got := timezoneAlias(t, key, "GMT+03:00"); got != "GMT"+suffix {
		t.Fatalf("label %q and %q disagree", label, got)
	}
	for _, source := range []string{"2026-11-28T12:00:00+03:00", "2026-11-28 13:30+03:00", "2026-11-28t23:59:59.123456+03:00"} {
		got := timezoneAlias(t, key, source)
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
	if got := timezoneAlias(t, key, "UTC+05:30"); !strings.HasSuffix(got, ":30") {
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
	raw, _ := domain.NewSecretText(text)
	c, ok := Generate(domain.NewSessionKey([32]byte{3}), domain.Value{Type: domain.EntityTypeCoordinates, Category: domain.CategoryPII, Original: raw, Structure: kind}, "", "", 0)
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
