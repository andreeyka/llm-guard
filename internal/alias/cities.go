// Package alias renders reversible, human-readable alternatives for supported findings.
package alias

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Nominative, genitive, dative, accusative, instrumental and prepositional.
type paradigm [6]string

// Keep nominative/accusative distinctions in the generated name. Otherwise
// "Москву" and "Москва" would both be rendered by a single masculine form.
const cityPoolPerClass = 100

func inventedCity(index int, feminine bool) paradigm {
	roots := [...]string{"Велар", "Нивел", "Тарвен", "Лорвил", "Мелвар", "Ранвел", "Фелвин", "Саврел", "Ярвел", "Далвин", "Каврен", "Зорил", "Верлан", "Талвир", "Шавен", "Келмар", "Ливрен", "Бравил", "Орвин", "Лирвал"}
	suffixes := [...]string{"ск", "дорск", "ленск", "венск", "марск"}
	if feminine {
		suffixes = [...]string{"дора", "мена", "вена", "рина", "лира"}
	}
	name := roots[index/len(suffixes)] + suffixes[index%len(suffixes)]
	if feminine {
		stem := strings.TrimSuffix(name, "а")
		return paradigm{name, stem + "ы", stem + "е", stem + "у", stem + "ой", stem + "е"}
	}
	return paradigm{name, name + "а", name + "у", name, name + "ом", name + "е"}
}

var sourceCities = []paradigm{
	{"Москва", "Москвы", "Москве", "Москву", "Москвой", "Москве"},
	{"Самара", "Самары", "Самаре", "Самару", "Самарой", "Самаре"},
	{"Тула", "Тулы", "Туле", "Тулу", "Тулой", "Туле"},
	{"Уфа", "Уфы", "Уфе", "Уфу", "Уфой", "Уфе"},
	{"Астана", "Астаны", "Астане", "Астану", "Астаной", "Астане"},
	{"Прага", "Праги", "Праге", "Прагу", "Прагой", "Праге"},
	{"Варшава", "Варшавы", "Варшаве", "Варшаву", "Варшавой", "Варшаве"},
	{"Рига", "Риги", "Риге", "Ригу", "Ригой", "Риге"},
	{"Вологда", "Вологды", "Вологде", "Вологду", "Вологдой", "Вологде"},
	{"Одесса", "Одессы", "Одессе", "Одессу", "Одессой", "Одессе"},
	{"Казань", "Казани", "Казани", "Казань", "Казанью", "Казани"},
	{"Тверь", "Твери", "Твери", "Тверь", "Тверью", "Твери"},
	{"Пермь", "Перми", "Перми", "Пермь", "Пермью", "Перми"},
	{"Тюмень", "Тюмени", "Тюмени", "Тюмень", "Тюменью", "Тюмени"},
	{"Ярославль", "Ярославля", "Ярославлю", "Ярославль", "Ярославлем", "Ярославле"},
	{"Нижний Новгород", "Нижнего Новгорода", "Нижнему Новгороду", "Нижний Новгород", "Нижним Новгородом", "Нижнем Новгороде"},
	{"Ростов-на-Дону", "Ростова-на-Дону", "Ростову-на-Дону", "Ростов-на-Дону", "Ростовом-на-Дону", "Ростове-на-Дону"},
	{"Великий Новгород", "Великого Новгорода", "Великому Новгороду", "Великий Новгород", "Великим Новгородом", "Великом Новгороде"},
	{"Санкт-Петербург", "Санкт-Петербурга", "Санкт-Петербургу", "Санкт-Петербург", "Санкт-Петербургом", "Санкт-Петербурге"},
}

func init() {
	for _, name := range strings.Fields("Петербург Новосибирск Екатеринбург Омск Томск Иркутск Красноярск Владивосток Волгоград Краснодар Воронеж Челябинск Хабаровск Калининград Минск Ереван Берлин Лондон Париж Таллин Ташкент Бишкек") {
		sourceCities = append(sourceCities, paradigm{name, name + "а", name + "у", name, name + "ом", name + "е"})
	}
	for _, name := range strings.Fields("Сочи Тбилиси Гюмри Баку Алматы Токио Moscow Yerevan Berlin London Paris Novosibirsk Kazan Tbilisi Gyumri") {
		sourceCities = append(sourceCities, paradigm{name, name, name, name, name, name})
	}
	for _, city := range sourceCities {
		for _, form := range city {
			sourceByForm[strings.ToLower(form)] = city
		}
	}
}

var sourceByForm = make(map[string]paradigm)

// KnownCityForms supplies the exact same source vocabulary to rule compilation.
func KnownCityForms() []string {
	forms := make([]string, 0, len(sourceByForm))
	for form := range sourceByForm {
		forms = append(forms, form)
	}
	slices.Sort(forms)
	return forms
}

func lookupCity(original, before string) (paradigm, int, bool) {
	city, ok := sourceByForm[strings.ToLower(original)]
	if !ok {
		// For an explicit city field without a lexical entry only the observed
		// source spelling is known. Do not invent source forms on restoration.
		stem := strings.ToLower(original)
		for _, ending := range []string{"ском", "ска", "ску", "ске", "ск"} {
			if strings.HasSuffix(stem, ending) {
				nominative := original[:len(original)-len(ending)] + matchCase("ск", original)
				city = paradigm{nominative, nominative + "а", nominative + "у", nominative, nominative + "ом", nominative + "е"}
				for i, form := range city {
					if strings.EqualFold(form, original) {
						return city, i, true
					}
				}
			}
		}
		return paradigm{original, original, original, original, original, original}, 0, true
	}
	before = strings.TrimRightFunc(before, unicode.IsSpace)
	pos := strings.LastIndexFunc(before, func(r rune) bool { return !unicode.IsLetter(r) })
	if pos >= 0 {
		_, w := utf8.DecodeRuneInString(before[pos:])
		before = before[pos+w:]
	}
	preferred := -1
	switch strings.ToLower(before) {
	case "из", "от", "до", "около", "вокруг", "для", "близ", "возле":
		preferred = 1
	case "к", "ко", "по":
		preferred = 2
	case "через", "про":
		preferred = 3
	case "над", "перед", "между":
		preferred = 4
	case "в", "во", "на", "о", "об", "при":
		preferred = 5
	}
	if preferred >= 0 && strings.EqualFold(city[preferred], original) {
		return city, preferred, true
	}
	for i, form := range city {
		if strings.EqualFold(form, original) {
			return city, i, true
		}
	}
	return city, 0, false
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

var transliterate = strings.NewReplacer("Б", "B", "О", "O", "К", "K", "З", "Z", "Ш", "Sh", "В", "V", "Н", "N", "Т", "T", "Л", "L", "М", "M", "Р", "R", "Ф", "F", "С", "S", "Я", "Ya", "Д", "D", "а", "a", "в", "v", "д", "d", "е", "e", "и", "i", "к", "k", "л", "l", "м", "m", "н", "n", "о", "o", "р", "r", "с", "s", "ы", "y", "у", "u", "й", "y")
