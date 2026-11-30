package engine

import (
	"fmt"
	"math/rand/v2"
	"strings"
)

// corpusRussian is what users of Russian services send: correspondence,
// contracts and forms, service logs with Cyrillic messages, and code with
// Russian comments and strings. About one item in three carries personal
// data: names with patronymics, addresses, SNILS, INN, passports, phones.
const corpusRussian corpusKind = "ru"

var (
	ruFirst      = []string{"Иван", "Пётр", "Алексей", "Мария", "Анна", "Елена", "Дмитрий", "Ольга", "Сергей", "Татьяна", "Николай", "Юлия"}
	ruMiddle     = []string{"Иванович", "Петрович", "Алексеевич", "Сергеевна", "Николаевна", "Дмитриевна", "Андреевич", "Викторовна"}
	ruLast       = []string{"Иванов", "Петров", "Сидоров", "Смирнова", "Кузнецова", "Попов", "Васильева", "Соколов", "Михайлова", "Новиков"}
	ruCities     = []string{"Москва", "Санкт-Петербург", "Казань", "Новосибирск", "Екатеринбург", "Нижний Новгород", "Самара", "Ростов-на-Дону"}
	ruStreetKind = []string{"ул.", "улица", "пр.", "проспект", "пер.", "б-р", "наб.", "шоссе", "пл."}
	ruStreetName = []string{"Лесная", "Ленина", "Мира", "Садовая", "Гагарина", "Пушкина", "Строителей", "Победы", "Центральная"}
	ruWords      = strings.Fields("и в не на что с по это к как из у за от о так мы для же когда уже вы был она если только его или бы при до этот который время дело день раз работа слово место вопрос сторона ответ система проект сервис запрос клиент заказ доставка данные пользователь договор оплата счёт документ срок условия стороны обязуется настоящий порядок")
	ruLogVerbs   = []string{"заказ создан", "платёж принят", "не удалось подключиться к базе", "пользователь вошёл", "сессия истекла", "отправлено уведомление", "ошибка проверки подписи", "повтор запроса"}
	ruCodeNouns  = []string{"клиент", "заказ", "адрес", "договор", "платёж", "паспорт", "документ"}
)

func ruSentence(r *rand.Rand, n int) string {
	ws := make([]string, n)
	for i := range ws {
		ws[i] = pick(r, ruWords)
	}
	first := []rune(ws[0])
	ws[0] = strings.ToUpper(string(first[:1])) + string(first[1:])
	return strings.Join(ws, " ")
}

func ruName(r *rand.Rand) string {
	last, first, middle := pick(r, ruLast), pick(r, ruFirst), pick(r, ruMiddle)
	female := strings.HasSuffix(first, "а") || strings.HasSuffix(first, "я")
	if female != strings.HasSuffix(last, "а") {
		if female {
			last += "а"
		} else {
			last = strings.TrimSuffix(last, "а")
		}
	}
	for female != strings.HasSuffix(middle, "на") {
		middle = pick(r, ruMiddle)
	}
	return last + " " + first + " " + middle
}

func ruAddress(r *rand.Rand) string {
	return fmt.Sprintf("г. %s, %s %s, д. %d, кв. %d", pick(r, ruCities), pick(r, ruStreetKind), pick(r, ruStreetName), 1+r.IntN(150), 1+r.IntN(300))
}

func ruDigits(r *rand.Rand, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('0' + r.IntN(10))
	}
	return string(b)
}

// The numbers carry valid check digits, as real documents do, so the
// validators of the SNILS, INN and OGRN rules run on them and accept them.

func ruSNILS(r *rand.Rand) string {
	d := ruDigits(r, 9)
	sum := 0
	for i := range 9 {
		sum += int(d[i]-'0') * (9 - i)
	}
	if sum %= 101; sum > 99 {
		sum = 0
	}
	return fmt.Sprintf("%s-%s-%s %02d", d[:3], d[3:6], d[6:9], sum)
}

// ruCheckDigit appends sum(digit*weight) % 11 % 10 to d.
func ruCheckDigit(d string, weights ...int) string {
	sum := 0
	for i, w := range weights {
		sum += int(d[len(d)-len(weights)+i]-'0') * w
	}
	return d + string(byte('0'+sum%11%10))
}

func ruINNOrg(r *rand.Rand) string {
	return ruCheckDigit(ruDigits(r, 9), 2, 4, 10, 3, 5, 9, 4, 6, 8)
}

func ruINNPerson(r *rand.Rand) string {
	d := ruCheckDigit(ruDigits(r, 10), 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
	return ruCheckDigit(d, 3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
}

func ruOGRN(r *rand.Rand) string {
	d := "1" + ruDigits(r, 11)
	var rest int64
	for _, c := range d {
		rest = (rest*10 + int64(c-'0')) % 11
	}
	return d + string(byte('0'+rest%10))
}

func ruPhone(r *rand.Rand) string {
	d := ruDigits(r, 7)
	return fmt.Sprintf("+7 (9%02d) %s-%s-%s", r.IntN(100), d[:3], d[3:5], d[5:])
}

// writeRussianItem emits one message, document fragment, log block or
// source file in Russian.
func writeRussianItem(b *strings.Builder, r *rand.Rand) {
	personal := r.IntN(3) == 0
	switch r.IntN(4) {
	case 0: // correspondence
		fmt.Fprintf(b, "Здравствуйте, %s!\n%s. %s.\n", pick(r, ruFirst), ruSentence(r, 12), ruSentence(r, 9))
		if personal {
			switch r.IntN(4) {
			case 0:
				fmt.Fprintf(b, "Мой паспорт %s %s, выдан %02d.%02d.20%02d. СНИЛС %s.\n", ruDigits(r, 2)+" "+ruDigits(r, 2), ruDigits(r, 6), 1+r.IntN(28), 1+r.IntN(12), r.IntN(25), ruSNILS(r))
			case 1:
				fmt.Fprintf(b, "Адрес доставки: %s. Телефон %s.\n", ruAddress(r), ruPhone(r))
			case 2:
				fmt.Fprintf(b, "ИНН %s, почта %s@mail.ru.\n", ruINNPerson(r), strings.ToLower(pick(r, []string{"ivan", "anna", "petrov", "smirnova"})))
			default:
				fmt.Fprintf(b, "Получатель: %s, дата рождения %02d.%02d.19%02d.\n", ruName(r), 1+r.IntN(28), 1+r.IntN(12), 50+r.IntN(50))
			}
		}
		fmt.Fprintf(b, "С уважением,\n%s\n\n", pick(r, ruFirst))
	case 1: // contracts and forms
		fmt.Fprintf(b, "ДОГОВОР № %d/2026\nг. %s, %d ноября 2026 г.\n", 1+r.IntN(400), pick(r, ruCities), 1+r.IntN(30))
		for range 2 + r.IntN(4) {
			fmt.Fprintf(b, "%d.%d. %s. %s.\n", 1+r.IntN(9), 1+r.IntN(9), ruSentence(r, 14), ruSentence(r, 8))
		}
		if personal {
			fmt.Fprintf(b, "Заказчик: %s, паспорт серия %s номер %s, зарегистрирован по адресу: %s.\n", ruName(r), ruDigits(r, 4), ruDigits(r, 6), ruAddress(r))
			fmt.Fprintf(b, "Исполнитель: ООО «Ромашка», ИНН %s, КПП %s, ОГРН %s.\n", ruINNOrg(r), ruDigits(r, 9), ruOGRN(r))
		}
		b.WriteString("\n")
	case 2: // service logs with Cyrillic messages
		for range 3 + r.IntN(6) {
			fmt.Fprintf(b, "2026-11-%02dT%02d:%02d:%02d.%03dZ %s %s id=%s", 1+r.IntN(30), r.IntN(24), r.IntN(60), r.IntN(60), r.IntN(1000), pick(r, levels), pick(r, ruLogVerbs), hexString(r, 12))
			if personal && r.IntN(2) == 0 {
				fmt.Fprintf(b, " клиент=%q телефон=%s", ruName(r), ruPhone(r))
			} else {
				fmt.Fprintf(b, " клиент=%d сумма=%d.%02d руб.", r.IntN(100000), r.IntN(50000), r.IntN(100))
			}
			b.WriteString("\n")
		}
	default: // code with Russian comments and strings
		noun := pick(r, ruCodeNouns)
		fn := ident(r)
		fmt.Fprintf(b, "// %s проверяет %s: %s.\nfunc %s(ctx context.Context, id int64) error {\n", fn, noun, strings.ToLower(ruSentence(r, 7)), fn)
		for range 2 + r.IntN(5) {
			switch r.IntN(3) {
			case 0:
				fmt.Fprintf(b, "\t// %s.\n", ruSentence(r, 8))
			case 1:
				fmt.Fprintf(b, "\tif err := %s(ctx, id); err != nil {\n\t\treturn fmt.Errorf(\"не удалось обработать %s %%d: %%w\", id, err)\n\t}\n", ident(r), noun)
			default:
				fmt.Fprintf(b, "\tlog.Printf(\"%s: %%v\", %s)\n", ruSentence(r, 4), pick(r, codeNouns))
			}
		}
		if personal {
			fmt.Fprintf(b, "\t// Пример для теста: %s, %s.\n", ruName(r), ruAddress(r))
		}
		b.WriteString("\treturn nil\n}\n\n")
	}
}
