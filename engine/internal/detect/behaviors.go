package detect

import (
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"strings"
	"unicode"
	"unicode/utf8"
)

func secretLeadingDelimiter(text string, start domain.ByteOffset, delimiters string) bool {
	return start == 0 || strings.ContainsRune(delimiters, runeBefore(text, int(start)))
}

func secretBehaviorAccepts(b catalog.CheckID, text string, valueSpan, matchSpan domain.Span, azure *azureStorageScan) bool {
	start, end := int(valueSpan.Start), int(valueSpan.End)
	value := text[start:end]
	switch b {
	case catalog.SecretAzureStorageAccountKey:
		return azure.accountKeyValid(text, valueSpan, matchSpan)
	case catalog.SecretAzureStorageAccountSAS:
		return azure.accountSASValid(text, valueSpan, matchSpan)
	case catalog.SecretExcludeAnthropic:
		return !strings.HasPrefix(value, "sk-ant-")
	case catalog.ContextOutsideNumberRow:
		return !numericRowContinues(text[:start], text[end:])
	case catalog.SecretASCIILetterLead:
		r := runeBefore(text, int(matchSpan.Start))
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z')
	case catalog.SecretUnicodeWordLead:
		offset := int(matchSpan.Start)
		return isWordRune(runeBefore(text, offset)) != isWordRune(runeAt(text, offset))
	case catalog.SecretUnicodeWordEnd:
		offset := int(matchSpan.End)
		return isWordRune(runeBefore(text, offset)) != isWordRune(runeAt(text, offset))
	case catalog.SecretUnicodeValueEnd:
		return isWordRune(runeBefore(text, end)) != isWordRune(runeAt(text, end))
	case catalog.SecretCurlWordPrefix:
		offset := int(matchSpan.Start)
		return int(matchSpan.End)-offset >= 4 && strings.EqualFold(text[offset:offset+4], "curl") && !isWordRune(runeBefore(text, offset)) && !isWordRune(runeAt(text, offset+4))
	case catalog.SecretContextPhraseLead:
		return secretLeadingDelimiter(text, matchSpan.Start, " \t\r\n,;!?，。")
	case catalog.SecretCLIArgumentLead:
		return secretLeadingDelimiter(text, matchSpan.Start, " \t")
	case catalog.SecretExcludeReference:
		lower := pythonLower(value)
		for _, prefix := range []string{"os.getenv", "os.environ", "process.env", "system.getenv", "getenv(", "config[", "settings.", "vault", "${", "$("} {
			if strings.HasPrefix(lower, prefix) {
				return false
			}
		}
		return true
	case catalog.SecretExcludeNumericURLPassword:
		scheme := strings.Index(value, "://")
		if scheme < 0 {
			return false
		}
		colon := strings.IndexByte(value[scheme+3:], ':')
		if colon < 0 {
			return false
		}
		password := strings.TrimSuffix(value[scheme+3+colon+1:], "@")
		length := utf8.RuneCountInString(password)
		if length < 2 || length > 5 {
			return true
		}
		for _, r := range password {
			if !unicode.IsDigit(r) {
				return true
			}
		}
		return false
	case catalog.SecretExcludeFunctionCall:
		tail := text[end:]
		for len(tail) > 0 {
			r, size := utf8.DecodeRuneInString(tail)
			if !asciiAlnum(r) && r != '_' {
				break
			}
			tail = tail[size:]
		}
		return !strings.HasPrefix(tail, "(")
	case catalog.SecretEntropyTokenBoundaries:
		tokenRune := func(r rune) bool { return asciiAlnum(r) || strings.ContainsRune("+/=_-", r) }
		if tokenRune(runeBefore(text, start)) || tokenRune(runeAt(text, end)) || strings.HasSuffix(text[:start], "base64,") {
			return false
		}
		if len(value) == 34 && strings.HasPrefix(value, "AC") {
			hex := true
			for _, r := range value[2:] {
				if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
					hex = false
				}
			}
			if hex {
				return false
			}
		}
		return true
	default:
		return false
	}
}
