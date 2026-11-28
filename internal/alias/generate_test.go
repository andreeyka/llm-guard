package alias

import (
	"llm-guard/internal/domain"
	"strings"
	"testing"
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
	c, ok := Generate(key, "turn", v, "в ", "", 0)
	if !ok || c.Forms[c.Display] != "Москве" || len(c.Forms) < 5 {
		t.Fatalf("bad variants: %v", c)
	}
	v.Original, _ = domain.NewSecretText("Москвы")
	d, _ := Generate(key, "turn", v, "из ", "", 0)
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
			c, ok := Generate(key, "turn", domain.Value{Type: s.kind, Category: domain.CategoryPII, Original: raw}, "", "", 0)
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
	c, _ := Generate(domain.SessionKey{}, "example", domain.Value{Type: domain.EntityTypeCity, Category: domain.CategoryPII, Original: original}, "в ", "", 0)
	for _, source := range c.Forms {
		if source == "Нижнего Новгорода" {
			return
		}
	}
	t.Fatal("missing capitalized genitive of both parts")
}
