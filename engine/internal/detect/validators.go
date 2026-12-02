package detect

import (
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

type spanNormalizer func(string, int, int) (int, int)

// validationInput is a view of the original match. Prefix excludes the value
// capture, and is empty for rules that match a value without a label.
type validationInput struct {
	prefix string
	value  string
}

type validatorSpec struct {
	validate  func(validationInput) bool
	normalize spanNormalizer
	// slide retries a rejected match at each later word inside it, for
	// patterns of a fixed number of words (slide.go).
	slide bool
}

// validatorRegistry is the closed registry of typed validator implementations.
var validatorRegistry = map[catalog.CheckID]validatorSpec{
	catalog.ValidatorDomainName:             {validate: valueValidator(publicDomainName)},
	catalog.ValidatorISOOffsetTimestamp:     {validate: valueValidator(isoOffsetTimestamp)},
	catalog.ValidatorTimezone:               {validate: valueValidator(ianaTimezone)},
	catalog.ValidatorGridCoordinates:        {validate: valueValidator(gridCoordinates)},
	catalog.ValidatorCoordinates:            {validate: valueValidator(coordinatePair)},
	catalog.ValidatorLuhn:                   {validate: valueValidator(func(value string) bool { return luhnValid(digitsOnly(value)) })},
	catalog.ValidatorSNILS:                  {validate: valueValidator(func(value string) bool { return snilsValid(digitsOnly(value)) })},
	catalog.ValidatorINNPerson:              {validate: valueValidator(func(value string) bool { return innPersonValid(digitsOnly(value)) })},
	catalog.ValidatorINNOrg:                 {validate: valueValidator(func(value string) bool { return innOrgValid(digitsOnly(value)) })},
	catalog.ValidatorOGRN:                   {validate: valueValidator(func(value string) bool { return ogrnValid(digitsOnly(value)) })},
	catalog.ValidatorOGRNIP:                 {validate: valueValidator(func(value string) bool { return ogrnipValid(digitsOnly(value)) })},
	catalog.ValidatorIBANMod97:              {validate: valueValidator(ibanValid)},
	catalog.ValidatorEmailASCII:             {validate: valueValidator(emailASCIIValid)},
	catalog.ValidatorPaymentCard:            {validate: valueValidator(func(value string) bool { return paymentCardValid(digitsOnly(value)) })},
	catalog.ValidatorIPv4:                   {validate: valueValidator(ipv4Valid)},
	catalog.ValidatorIPv6:                   {validate: valueValidator(ipv6Valid), normalize: normalizeIPv6Span},
	catalog.ValidatorUserHostDNS:            {validate: userHostValidator(dnsHostValid)},
	catalog.ValidatorUserHostIPv4:           {validate: userHostValidator(ipv4Valid)},
	catalog.ValidatorUserHostIPv6:           {validate: userHostValidator(bracketedIPv6Valid)},
	catalog.ValidatorEmailPersonal:          {validate: valueValidator(emailPersonalValid)},
	catalog.ValidatorNameWithPatronymic:     {validate: valueValidator(nameWithPatronymicValid), slide: true},
	catalog.ValidatorFIOInitials:            {validate: valueValidator(fioInitialsValid)},
	catalog.ValidatorDNI:                    {validate: valueValidator(dniValid)},
	catalog.ValidatorSSN:                    {validate: valueValidator(ssnValid)},
	catalog.ValidatorSocialSecurity:         {validate: socialSecurityValid},
	catalog.ValidatorPhoneFormattedTenDigit: {validate: valueValidator(formattedTenDigitPhoneValid)},
	catalog.ValidatorPhoneE164:              {validate: valueValidator(e164PhoneValid), normalize: normalizePhoneSpan},
	catalog.ValidatorMixedChars:             {validate: valueValidator(mixedCharsValid)},
	catalog.ValidatorNotFQCN:                {validate: valueValidator(func(s string) bool { return !fqcnPattern.MatchString(strings.TrimFunc(s, pythonWhitespace)) })},
}

var fqcnPattern = regexp.MustCompile(`^[a-z][a-z0-9]*(?:\.[a-z][a-z0-9]*){2,}\.[A-Z][A-Za-z0-9]*$`)

func mixedCharsValid(value string) bool {
	alpha, digit := false, false
	for _, r := range value {
		alpha = alpha || unicode.IsLetter(r)
		digit = digit || pythonIsDigit(r)
	}
	return alpha && digit
}

func valueValidator(check func(string) bool) func(validationInput) bool {
	return func(input validationInput) bool { return check(input.value) }
}

func userHostValidator(check func(string) bool) func(validationInput) bool {
	return func(input validationInput) bool {
		_, host, found := strings.Cut(input.value, "@")
		return found && check(host)
	}
}

func dnsHostValid(host string) bool {
	dot := strings.LastIndexByte(host, '.')
	return len(host) <= 253 && (dot < 0 || !asciiDigits(host[dot+1:]))
}

// pythonWhitespace matches str.isspace(), including four information
// separators outside Go's Unicode White_Space property. Keep this in sync
// with the explicit RE2 whitespace classes in rules/pii.yaml.
func pythonWhitespace(r rune) bool {
	return unicode.IsSpace(r) || r >= '\u001c' && r <= '\u001f'
}

func digitsOnly(value string) string {
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] >= '0' && value[i] <= '9' {
			b.WriteByte(value[i])
		}
	}
	return b.String()
}

func luhnValid(digits string) bool {
	if digits == "" {
		return false
	}
	total := 0
	parity := len(digits) % 2
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return false
		}
		digit := int(digits[i] - '0')
		if i%2 == parity {
			digit *= 2
			if digit > 9 {
				digit -= 9
			}
		}
		total += digit
	}
	return total%10 == 0
}

func snilsValid(digits string) bool {
	if len(digits) != 11 {
		return false
	}
	checksum := 0
	for i := 0; i < 9; i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return false
		}
		checksum += int(digits[i]-'0') * (9 - i)
	}
	checksum %= 101
	if checksum > 99 {
		checksum = 0
	}
	return digits[9:] == leftPad2(checksum)
}

func leftPad2(value int) string {
	if value < 10 {
		return "0" + strconv.Itoa(value)
	}
	return strconv.Itoa(value)
}

func innPersonValid(digits string) bool {
	if len(digits) != 12 || !asciiDigits(digits) {
		return false
	}
	w1 := [...]int{7, 2, 4, 10, 3, 5, 9, 4, 6, 8}
	w2 := [...]int{3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8}
	d := make([]int, 12)
	for i := range d {
		d[i] = int(digits[i] - '0')
	}
	first := 0
	for i, weight := range w1 {
		first += d[i] * weight
	}
	originalTenth := d[10]
	d[10] = first % 11 % 10
	second := 0
	for i, weight := range w2 {
		second += d[i] * weight
	}
	return d[11] == second%11%10 && originalTenth == first%11%10
}

func innOrgValid(digits string) bool {
	if len(digits) != 10 || !asciiDigits(digits) {
		return false
	}
	weights := [...]int{2, 4, 10, 3, 5, 9, 4, 6, 8}
	sum := 0
	for i, weight := range weights {
		sum += int(digits[i]-'0') * weight
	}
	return int(digits[9]-'0') == sum%11%10
}

func ogrnValid(digits string) bool {
	if len(digits) != 13 || !asciiDigits(digits) {
		return false
	}
	value, err := strconv.ParseInt(digits[:12], 10, 64)
	return err == nil && int(digits[12]-'0') == int(value%11%10)
}

func ogrnipValid(digits string) bool {
	if len(digits) != 15 || !asciiDigits(digits) {
		return false
	}
	value, err := strconv.ParseInt(digits[:14], 10, 64)
	return err == nil && int(digits[14]-'0') == int(value%13%10)
}

func asciiDigits(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

func ibanValid(value string) bool {
	compact := strings.ToUpper(strings.ReplaceAll(value, " ", ""))
	if len(compact) < 15 || len(compact) > 34 {
		return false
	}
	rearranged := compact[4:] + compact[:4]
	remainder := 0
	for i := 0; i < len(rearranged); i++ {
		ch := rearranged[i]
		switch {
		case ch >= '0' && ch <= '9':
			remainder = (remainder*10 + int(ch-'0')) % 97
		case ch >= 'A' && ch <= 'Z':
			number := int(ch-'A') + 10
			remainder = (remainder*10 + number/10) % 97
			remainder = (remainder*10 + number%10) % 97
		default:
			return false
		}
	}
	return remainder == 1
}

func emailASCIIValid(value string) bool {
	value = strings.TrimFunc(value, pythonWhitespace)
	if value == "" || len(value) > 254 || !strings.Contains(value, "@") {
		return false
	}
	at := strings.LastIndexByte(value, '@')
	local, domain := value[:at], value[at+1:]
	if local == "" || domain == "" || len(local) > 64 || len(domain) > 253 {
		return false
	}
	if strings.Contains(local, "..") || local[0] == '.' || local[len(local)-1] == '.' {
		return false
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return false
	}
	for i, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		if i == len(labels)-1 {
			for _, r := range label {
				if !unicode.IsLetter(r) {
					return false
				}
			}
		}
	}
	return true
}

var noReplyLocalParts = stringSet(
	"noreply", "no-reply", "no_reply", "donotreply", "do-not-reply",
	"notifications", "notification", "mailer-daemon", "postmaster", "bounce",
	"auto", "automated", "system", "admin", "info", "support", "help",
	"feedback", "alert", "alerts",
)

func emailPersonalValid(value string) bool {
	value = pythonLower(strings.TrimFunc(value, pythonWhitespace))
	at := strings.LastIndexByte(value, '@')
	if at < 0 {
		return false
	}
	if noReplyLocalParts[value[:at]] {
		return false
	}
	host := value[at+1:]
	if host == "localhost" || host == "invalid" {
		return false
	}
	label, suffix, _ := strings.Cut(host, ".")
	switch suffix {
	case "com", "org", "net":
		return label != "example" && label != "test"
	default:
		return true
	}
}

func paymentCardValid(digits string) bool {
	if len(digits) < 13 || len(digits) > 19 || !asciiDigits(digits) || !luhnValid(digits) {
		return false
	}
	n := len(digits)
	if digits[0] == '4' {
		return n == 13 || n == 16 || n == 19
	}
	if digits[:2] == "34" || digits[:2] == "37" {
		return n == 15
	}
	p2, _ := strconv.Atoi(digits[:2])
	p3, _ := strconv.Atoi(digits[:3])
	p4, _ := strconv.Atoi(digits[:4])
	if (p2 >= 51 && p2 <= 55) || (p4 >= 2221 && p4 <= 2720) {
		return n == 16
	}
	if p4 == 6011 || (p3 >= 644 && p3 <= 649) || digits[:2] == "65" || digits[:2] == "62" {
		return n >= 16 && n <= 19
	}
	if p4 >= 2200 && p4 <= 2204 {
		return n >= 16 && n <= 19
	}
	return false
}

func ipv4Valid(value string) bool {
	addr, err := netip.ParseAddr(strings.TrimFunc(value, pythonWhitespace))
	return err == nil && addr.Is4()
}

func ipv6Valid(value string) bool {
	candidate := strings.Trim(strings.TrimFunc(value, pythonWhitespace), "[]")
	if len(candidate) < 6 || strings.Trim(candidate, ":") == "" {
		return false
	}
	return parseIPv6(candidate, false)
}

func bracketedIPv6Valid(value string) bool {
	value, open := strings.CutPrefix(value, "[")
	value, closed := strings.CutSuffix(value, "]")
	return open && closed && parseIPv6(value, true)
}

func parseIPv6(value string, allowMapped bool) bool {
	addr, err := netip.ParseAddr(value)
	return err == nil && addr.Is6() && (allowMapped || !addr.Is4In6())
}

const dniLetters = "TRWAGMYFPDXBNJZSQVHLCKE"

func dniValid(value string) bool {
	var b strings.Builder
	for _, r := range strings.ToUpper(value) {
		if r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' {
			b.WriteRune(r)
		}
	}
	compact := b.String()
	if len(compact) != 9 {
		return false
	}
	switch compact[0] {
	case 'X':
		compact = "0" + compact[1:]
	case 'Y':
		compact = "1" + compact[1:]
	case 'Z':
		compact = "2" + compact[1:]
	}
	if !asciiDigits(compact[:8]) {
		return false
	}
	number, err := strconv.Atoi(compact[:8])
	return err == nil && dniLetters[number%23] == compact[8]
}

func ssnValid(value string) bool {
	return ssnDigitsValid(digitsOnly(value))
}

func socialSecurityValid(input validationInput) bool {
	label := strings.TrimRightFunc(input.prefix, func(r rune) bool {
		return pythonWhitespace(r) || r == ':' || r == '=' || r == '#'
	})
	digits := digitsOnly(input.value)
	// An explicit SSN label cannot fall back to the longer international
	// format. International labels classify by the entire captured value,
	// not by an SSN-shaped prefix. Nine-digit values still use SSN checks.
	if strings.EqualFold(label, "ssn") || len(digits) == 9 {
		return ssnDigitsValid(digits)
	}
	return true
}

func ssnDigitsValid(digits string) bool {
	if len(digits) != 9 {
		return false
	}
	area, group, serial := digits[:3], digits[3:5], digits[5:]
	return area != "000" && area != "666" && area[0] != '9' && group != "00" && serial != "0000"
}

func formattedTenDigitPhoneValid(value string) bool {
	return strings.ContainsAny(value, " .-()") || strings.HasPrefix(value, "+")
}

func e164PhoneValid(value string) bool {
	digits := digitsOnly(value)
	return len(digits) >= 8 && len(digits) <= 15
}

func normalizePhoneSpan(text string, start, end int) (int, int) {
	for end > start && (text[end-1] < '0' || text[end-1] > '9') {
		end--
	}
	return start, end
}

func normalizeIPv6Span(text string, start, end int) (int, int) {
	for end > start && (text[end-1] == '.' || text[end-1] == ':') && !strings.HasSuffix(text[start:end], "::") {
		end--
	}
	return start, end
}

var patronymicSuffixes = []string{
	"ович", "евич", "ьич", "овна", "евна", "ична", "инична", "ьична",
	"овича", "евича", "ьича", "овны", "евны", "ичны", "иничны", "ьичны",
	"овичу", "евичу", "ьичу", "овне", "евне", "ичне", "иничне", "ьичне",
	"овичем", "евичем", "ьичом", "ьичем", "овной", "евной", "ичной", "иничной", "ьичной",
	"овиче", "евиче", "ьиче",
}

func nameWithPatronymicValid(value string) bool {
	parts := strings.FieldsFunc(value, pythonWhitespace)
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		runes := []rune(part)
		if len(runes) < 2 || !(runes[0] >= 'А' && runes[0] <= 'Я' || runes[0] == 'Ё') {
			return false
		}
		for _, r := range runes[1:] {
			if !(r >= 'а' && r <= 'я' || r == 'ё' || r == '-') {
				return false
			}
		}
	}
	patronymic := pythonLower(parts[2])
	for _, suffix := range patronymicSuffixes {
		if strings.HasSuffix(patronymic, suffix) {
			return true
		}
	}
	return false
}

var cyrillicRoleWords = stringSet(
	"директор", "директора", "директору", "директором", "директоре", "начальник", "начальника", "начальнику", "начальником", "начальнике", "руководитель", "руководителя", "руководителю", "руководителем", "министр", "министра", "министру", "министром", "президент", "президента", "президенту", "президентом", "председатель", "председателя", "председателю", "председателем", "заместитель", "заместителя", "заместителю", "заместителем", "управляющий", "управляющего", "управляющему", "управляющим", "ректор", "ректора", "ректору", "ректором", "декан", "декана", "декану", "деканом", "заведующий", "заведующего", "заведующему", "заведующим", "бухгалтер", "бухгалтера", "бухгалтеру", "бухгалтером", "секретарь", "секретаря", "секретарю", "секретарём", "инспектор", "инспектора", "инспектору", "инспектором", "генеральный", "генерального", "генеральному", "генеральным", "главный", "главного", "главному", "главным", "исполнительный", "исполнительного", "исполнительному", "обязанности", "обязанностей", "обязанностям",
)

var cyrillicNonSurnameWords = stringSet(
	"фамилия", "фамилию", "фамилии", "фамилией", "имя", "имени", "именем", "отчество", "отчества", "отчеству", "отчеством", "фио", "инициалы", "инициалов", "инициалам", "получатель", "получателя", "отправитель", "отправителя", "телефон", "документ", "договор", "программа", "проект", "версия", "отчёт", "отчет",
)

func fioInitialsValid(value string) bool {
	for _, token := range strings.FieldsFunc(value, pythonWhitespace) {
		token = strings.Trim(token, ".,;:()[]")
		lettersOnly := strings.ReplaceAll(token, "-", "")
		if utf8.RuneCountInString(token) <= 2 || !allLetters(lettersOnly) {
			continue
		}
		lower := pythonLower(token)
		if cyrillicRoleWords[lower] || cyrillicNonSurnameWords[lower] {
			return false
		}
	}
	return true
}

func allLetters(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if !unicode.IsLetter(r) {
			return false
		}
	}
	return true
}

func stringSet(values ...string) map[string]bool {
	set := make(map[string]bool, len(values))
	for _, value := range values {
		set[value] = true
	}
	return set
}

func shannonEntropy(value string) float64 {
	if value == "" {
		return 0
	}
	frequency := make(map[rune]int)
	count := 0
	for _, r := range value {
		frequency[r]++
		count++
	}
	// The source accumulates in first-encounter order. Random map order can
	// round the sum to either side of a strict minimum.
	entropy := 0.0
	for _, r := range value {
		occurrences := frequency[r]
		if occurrences == 0 {
			continue
		}
		delete(frequency, r)
		probability := float64(occurrences) / float64(count)
		// Round the product before subtraction rather than allowing fusion.
		entropy -= float64(probability * math.Log2(probability))
	}
	return entropy
}
