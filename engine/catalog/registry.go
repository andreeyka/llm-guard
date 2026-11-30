package catalog

// The registries below are the closed vocabularies a rule YAML may use, in
// the order an editor offers them. Each value describes itself through its
// Description method; the loader accepts exactly these values.

// CheckGroup tells what a check does to a candidate.
type CheckGroup string

const (
	CheckGroupValue   CheckGroup = "value"   // validates the matched value
	CheckGroupContext CheckGroup = "context" // guards the context around it
	CheckGroupRecover CheckGroup = "recover" // recovers the full value
)

// Checks returns every check the loader accepts, with its group.
func Checks() []CheckEntry {
	value := []CheckID{
		ValidatorLuhn, ValidatorSNILS, ValidatorINNPerson, ValidatorINNOrg, ValidatorOGRN,
		ValidatorOGRNIP, ValidatorIBANMod97, ValidatorEmailASCII, ValidatorPaymentCard, ValidatorIPv4,
		ValidatorIPv6, ValidatorUserHostDNS, ValidatorUserHostIPv4, ValidatorUserHostIPv6,
		ValidatorEmailPersonal, ValidatorNameWithPatronymic, ValidatorFIOInitials, ValidatorDNI,
		ValidatorSSN, ValidatorSocialSecurity, ValidatorPhoneFormattedTenDigit, ValidatorPhoneE164,
		ValidatorMixedChars, ValidatorNotFQCN, ValidatorDomainName, ValidatorTimezone, ValidatorISOOffsetTimestamp,
		ValidatorCoordinates, ValidatorGridCoordinates,
	}
	context := []CheckID{
		SecretExcludeAnthropic, SecretExcludeNumericURLPassword, SecretExcludeReference,
		SecretASCIILetterLead, SecretExcludeFunctionCall, SecretEntropyTokenBoundaries,
		SecretUnicodeWordLead, SecretUnicodeWordEnd, SecretUnicodeValueEnd, SecretCurlWordPrefix,
		SecretContextPhraseLead, SecretCLIArgumentLead, SecretAzureStorageAccountKey,
		SecretAzureStorageAccountSAS, ContextOutsideNumberRow,
	}
	recover := []CheckID{CheckAssignmentValue, CheckQuotedBase64Continuation}
	var out []CheckEntry
	for _, group := range []struct {
		name CheckGroup
		ids  []CheckID
	}{{CheckGroupValue, value}, {CheckGroupContext, context}, {CheckGroupRecover, recover}} {
		for _, id := range group.ids {
			out = append(out, CheckEntry{ID: id, Group: group.name})
		}
	}
	return out
}

// CheckEntry is one check of the registry.
type CheckEntry struct {
	ID    CheckID
	Group CheckGroup
}

// Boundaries returns every boundary check, the empty default first.
func Boundaries() []Boundary {
	return []Boundary{BoundaryNone, BoundaryWord, BoundaryDigits, BoundaryAlnum, BoundaryPhone, BoundaryAddress,
		BoundaryIP, BoundaryIdentifier, BoundaryDNS, BoundaryCoordinate, BoundaryAuthority, BoundaryUserHost}
}

// Specificities returns every specificity, the empty default first.
func Specificities() []Specificity {
	return []Specificity{SpecificityDefault, SpecificityExplicitContext}
}

// RegexFlags returns every regular-expression flag.
func RegexFlags() []RegexFlag { return []RegexFlag{RegexFlagIgnoreCase, RegexFlagMultiline} }

// KeywordBoundaries returns every keyword guard.
func KeywordBoundaries() []KeywordBoundary {
	return []KeywordBoundary{KeywordBoth, KeywordLeading, KeywordTrailing, KeywordNone}
}
