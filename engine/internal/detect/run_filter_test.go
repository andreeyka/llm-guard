package detect

import (
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"reflect"
	"regexp"
	"regexp/syntax"
	"strings"
	"testing"
	"unicode/utf8"
)

// The run filter is only a shortcut: for every catalog rule that uses it the
// matches must equal a plain search over the whole text.
func TestRunFilterMatchesFullSearch(t *testing.T) {
	texts := []string{
		"55°45′21″N 37°37′03″E; N55°45.348′ E37°37.038′, затем 55°45′21″ с. ш., 37°37′03″ в. д.",
		"48 07.038 N 011 31.000 E и 55d 45m 21s N 37d 37m 03s E, s 12 e 34, 35ms s 200",
		"UTM 37U 412345 6178901; MGRS 37UDB1234567890 и 37U DB 12345 67890; 9G7VQJ2C+2V 8FVC9G8F+6X",
		"N55 E37N55 E37 N55.5 E37.5\n\tS 33.87 E 151.21|N1E1",
		"fe80::1ff:fe23:4567:890a 2001:db8::8a2e:370:7334 ::1 host 10.0.0.1",
		"K 12 ſ 34 K 5 ſ 6 55°N 37°E 55 ° 37 °, 1°2′3″ 4°5′6″",
		"\tif err := json.Unmarshal(resp.Body, &cfg.Items); err != nil { return 1 }\n2026-11-28 12:00:01 INFO id=4821 in 35ms status=200\n",
		"Сервис обработал 1532 запроса за 42 секунды, задержка 18 мс, 55.7558 37.6173 и 55,7558 37,6173.",
		"lat: 55.7558, lon: 37.6173; latitude=55.75&longitude=37.61; 4111 1111 1111 1111 cvv 123",
		"",
	}
	texts = append(texts, strings.Repeat(texts[0]+" x "+texts[2]+"\n", 40))
	used := 0
	catalog := fixtureEngine(t, "")
	for _, engine := range []*Engine{catalog, catalog.Observer()} {
		if engine == nil {
			continue
		}
		for i := range engine.rules {
			rule := &engine.rules[i]
			m := &rule.matcher
			if m.alphabet == nil {
				continue
			}
			used++
			for _, text := range texts {
				for _, limit := range []int{-1, 1, 3} {
					s := scratch{validUTF8: true}
					got, err := m.find(text, &s, limit, &domain.WorkBudget{})
					if err != nil {
						t.Fatal(err)
					}
					want := m.full.FindAllStringSubmatchIndex(text, limit)
					if !reflect.DeepEqual(got, want) {
						t.Errorf("%s limit %d on %q:\n got %v\nwant %v", rule.rule.ID, limit, text, got, want)
					}
				}
			}
		}
	}
	if used < 2 {
		t.Fatalf("run filter serves %d rules", used)
	}
}

func TestRunFilterSkipsOrdinaryText(t *testing.T) {
	engine := fixtureEngine(t, "")
	for _, id := range []string{"coordinates_dms", "coordinates_grid"} {
		var m *regexMatcher
		for i := range engine.rules {
			if string(engine.rules[i].rule.ID) == id {
				m = &engine.rules[i].matcher
			}
		}
		if m == nil || m.alphabet == nil {
			t.Fatalf("%s does not use the run filter", id)
		}
		text := strings.Repeat("\tif err := json.Unmarshal(resp.Body, &cfg.Items); err != nil { return fmt.Errorf(\"decode: %w\", err) }\n", 100)
		s := scratch{validUTF8: true}
		if got, err := m.find(text, &s, -1, &domain.WorkBudget{}); err != nil || got != nil || s.examined > len(text)/10 {
			t.Fatalf("%s searched %d of %d bytes: %v", id, s.examined, len(text), got)
		}
	}
}

func TestAlphabetAndDigitGroups(t *testing.T) {
	for _, tc := range []struct {
		pattern  string
		alphabet bool
		groups   int
	}{
		{`[0-9]{1,3}°[ \t]*[NS][,;][0-9]{1,3}°[EW]`, true, 2},
		{`(?i)[nsew][0-9]+(?:\.[0-9]+)?`, true, 1},
		{`[0-9]{2}[0-9]{2}`, true, 1},
		{`[0-9]+[a-f0-9]?[0-9]+`, true, 1},
		{`(?:[0-9]+x){2,3}[0-9]+`, true, 2},
		{`12ab34|5c6d7`, true, 2},
		{`[0-9a-f]{8}\+[a-f]*`, true, 0},
		{`\b[0-9]+ [0-9]+`, false, 2},
		{`^[0-9]+,[0-9]+$`, false, 2},
		// Any character may itself be a digit and join the two numbers.
		{`[0-9]+.[0-9]+`, false, 1},
		{`[!-~]+ [0-9]+`, false, 1},
	} {
		parsed, err := syntax.Parse(tc.pattern, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		alphabet := compileAlphabet(parsed)
		groups, _, _ := minDigitGroups(parsed)
		if (alphabet != nil) != tc.alphabet || groups != tc.groups {
			t.Errorf("%s: alphabet %v, digit groups %d", tc.pattern, alphabet != nil, groups)
		}
		if alphabet == nil {
			continue
		}
		// The bound must hold for whatever the expression really matches.
		re := regexp.MustCompile(tc.pattern)
		for _, text := range []string{"12°N,34°E", "n1.5", "1234", "1a2", "1x2x3", "12ab34", "5c6d7", "0000000a+", "1x22x333x4"} {
			for _, match := range re.FindAllString(text, -1) {
				count, inNumber := 0, false
				for len(match) > 0 {
					r, width := utf8.DecodeRuneInString(match)
					if digit := asciiDigit(r); digit && !inNumber {
						count++
						inNumber = true
					} else if !digit {
						inNumber = false
					}
					match = match[width:]
				}
				if count < groups {
					t.Errorf("%s matched text with %d numbers, bound %d", tc.pattern, count, groups)
				}
			}
		}
	}
}
