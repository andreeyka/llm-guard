package catalog

// CheckID names a check or value normalizer.
type CheckID string

const (
	ValidatorDomainName             CheckID = "public_dns_name"
	ValidatorISOOffsetTimestamp     CheckID = "iso_offset_timestamp"
	ValidatorTimezone               CheckID = "iana_timezone"
	ValidatorCoordinates            CheckID = "coordinates"
	ValidatorGridCoordinates        CheckID = "grid_coordinates"
	ValidatorLuhn                   CheckID = "luhn"
	ValidatorSNILS                  CheckID = "snils"
	ValidatorINNPerson              CheckID = "inn_person"
	ValidatorINNOrg                 CheckID = "inn_org"
	ValidatorOGRN                   CheckID = "ogrn"
	ValidatorOGRNIP                 CheckID = "ogrnip"
	ValidatorIBANMod97              CheckID = "iban_mod97"
	ValidatorEmailASCII             CheckID = "email_ascii"
	ValidatorPaymentCard            CheckID = "payment_card"
	ValidatorIPv4                   CheckID = "ip_v4"
	ValidatorIPv6                   CheckID = "ip_v6"
	ValidatorUserHostDNS            CheckID = "user_host_dns"
	ValidatorUserHostIPv4           CheckID = "user_host_ipv4"
	ValidatorUserHostIPv6           CheckID = "user_host_ipv6"
	ValidatorEmailPersonal          CheckID = "email_personal"
	ValidatorNameWithPatronymic     CheckID = "name_with_patronymic"
	ValidatorFIOInitials            CheckID = "fio_initials"
	ValidatorDNI                    CheckID = "dni"
	ValidatorSSN                    CheckID = "ssn"
	ValidatorSocialSecurity         CheckID = "social_security"
	ValidatorPhoneFormattedTenDigit CheckID = "phone_formatted_ten_digit"
	ValidatorPhoneE164              CheckID = "phone_e164"
	ValidatorMixedChars             CheckID = "mixed_chars"
	ValidatorNotFQCN                CheckID = "not_fqcn"
)

func (v CheckID) Description() string {
	switch v {
	case ValidatorDomainName:
		return "Complete DNS name with an ICANN public suffix"
	case ValidatorISOOffsetTimestamp:
		return "Valid local date and time with a non-zero numeric UTC offset"
	case ValidatorTimezone:
		return "Registered IANA time zone identifier"
	case ValidatorGridCoordinates:
		return "Valid projected grid reference or Plus Code"
	case ValidatorCoordinates:
		return "Latitude and longitude within geographic bounds"
	case ValidatorLuhn:
		return "Luhn checksum"
	case ValidatorSNILS:
		return "SNILS checksum"
	case ValidatorINNPerson:
		return "Twelve-digit INN checksum"
	case ValidatorINNOrg:
		return "Ten-digit INN checksum"
	case ValidatorOGRN:
		return "OGRN checksum"
	case ValidatorOGRNIP:
		return "OGRNIP checksum"
	case ValidatorIBANMod97:
		return "IBAN MOD-97 checksum"
	case ValidatorEmailASCII:
		return "ASCII email syntax and length restrictions"
	case ValidatorPaymentCard:
		return "Payment card BIN, length, and checksum restrictions"
	case ValidatorIPv4:
		return "Canonical IPv4 syntax"
	case ValidatorIPv6:
		return "IPv6 syntax using net/netip"
	case ValidatorUserHostDNS:
		return "DNS hostname length and nonnumeric final label for dotted hostnames"
	case ValidatorUserHostIPv4:
		return "IPv4 host in a user@host value"
	case ValidatorUserHostIPv6:
		return "Bracketed IPv6 host in a user@host value"
	case ValidatorEmailPersonal:
		return "Personal rather than service or reserved-example email"
	case ValidatorNameWithPatronymic:
		return "Three-part name and patronymic heuristic"
	case ValidatorFIOInitials:
		return "Initials without role or placeholder words"
	case ValidatorDNI:
		return "Control letter for national identification numbers"
	case ValidatorSSN:
		return "Social Security number area, group, and serial restrictions"
	case ValidatorSocialSecurity:
		return "International social security format with SSN checks for nine-digit values"
	case ValidatorPhoneFormattedTenDigit:
		return "Formatted ten-digit telephone number"
	case ValidatorPhoneE164:
		return "Formatted international number within the E.164 digit limit"
	case ValidatorMixedChars:
		return "Value contains both letters and digits"
	case ValidatorNotFQCN:
		return "Value is not a fully qualified class name"
	case SecretExcludeAnthropic:
		return "OpenAI prefix excludes Anthropic tokens"
	case SecretExcludeNumericURLPassword:
		return "URL password is not a two-to-five-digit port"
	case SecretExcludeReference:
		return "Password value is not a configuration/environment reference"
	case SecretASCIILetterLead:
		return "Match has no preceding ASCII letter"
	case SecretExcludeFunctionCall:
		return "Value is not a function-call identifier"
	case SecretEntropyTokenBoundaries:
		return "Full token excludes data URLs and public account identifiers"
	case SecretUnicodeWordLead:
		return "Unicode word boundary before the match"
	case SecretUnicodeWordEnd:
		return "Unicode word boundary after the match"
	case SecretUnicodeValueEnd:
		return "Unicode word boundary after the value capture"
	case SecretCurlWordPrefix:
		return "Unicode word boundaries around a matched curl command prefix"
	case SecretContextPhraseLead:
		return "Context phrase starts at the input boundary or after phrase punctuation or whitespace"
	case SecretCLIArgumentLead:
		return "CLI argument starts at the input boundary or after a space or tab"
	case SecretAzureStorageAccountKey:
		return "Canonical 64-byte AccountKey in a bounded explicit Azure Storage connection string"
	case SecretAzureStorageAccountSAS:
		return "Complete raw 32-byte Base64 sig in a bounded account SAS with required fields"
	case CheckAssignmentValue:
		return "Recover a bounded hexadecimal assignment value"
	case CheckQuotedBase64Continuation:
		return "Recover a quoted Base64 continuation"
	case ContextOutsideNumberRow:
		return "Not one pair of a longer row of blank-separated numbers"
	default:
		return ""
	}
}

// RegexFlag is the closed set of YAML regular-expression flags in use.
type RegexFlag string

const (
	RegexFlagIgnoreCase RegexFlag = "IGNORECASE"
	RegexFlagMultiline  RegexFlag = "MULTILINE"
)

func (f RegexFlag) Description() string {
	switch f {
	case RegexFlagIgnoreCase:
		return "Case-insensitive matching"
	case RegexFlagMultiline:
		return "Line-aware beginning and end anchors"
	default:
		return ""
	}
}

// Boundary replaces Python lookaround and Unicode word boundaries with typed checks.
type Boundary string

const (
	BoundaryNone       Boundary = ""
	BoundaryWord       Boundary = "word"
	BoundaryDigits     Boundary = "digits"
	BoundaryAlnum      Boundary = "alnum"
	BoundaryPhone      Boundary = "phone"
	BoundaryAddress    Boundary = "address"
	BoundaryIP         Boundary = "ip"
	BoundaryIdentifier Boundary = "identifier"
	BoundaryDNS        Boundary = "dns"
	BoundaryCoordinate Boundary = "coordinate"
	BoundaryUserHost   Boundary = "user_host"
	BoundaryAuthority  Boundary = "authority"
)

func (b Boundary) Description() string {
	switch b {
	case BoundaryNone:
		return "No additional boundary check"
	case BoundaryWord:
		return "Unicode word boundaries on both sides"
	case BoundaryDigits:
		return "No adjacent ASCII digit"
	case BoundaryAlnum:
		return "No adjacent ASCII letter or digit"
	case BoundaryPhone:
		return "No digit or separator-plus-digit extension on either side"
	case BoundaryAddress:
		return "Unicode word boundary on the left only"
	case BoundaryIP:
		return "No word character or dot extends the IP candidate"
	case BoundaryIdentifier:
		return "No adjacent Unicode letter, number, mark, underscore or hyphen"
	case BoundaryCoordinate:
		return "Complete coordinate outside identifiers or longer decimal numbers"
	case BoundaryDNS:
		return "Complete DNS token up to 253 ASCII bytes, excluding a final root or punctuation dot"
	case BoundaryUserHost:
		return "Complete user@host construct with no adjacent address or URI separators"
	case BoundaryAuthority:
		return "A host:port that starts a token and ends in a whole port, not the integer part of a decimal"
	default:
		return ""
	}
}

// Specificity chooses the semantic role when rules cover the same source span.
type Specificity string

const (
	SpecificityDefault         Specificity = ""
	SpecificityExplicitContext Specificity = "explicit-context"
)

func (s Specificity) Description() string {
	switch s {
	case SpecificityDefault:
		return "No explicit context: tier, priority and category decide"
	case SpecificityExplicitContext:
		return "Prefer a role established by explicit context on identical coverage"
	default:
		return ""
	}
}

// KeywordBoundary is the explicit source guard assignment for each keyword.
// There is no permissive zero value: a missing assignment fails compilation.
type KeywordBoundary string

const (
	KeywordBoth     KeywordBoundary = "both"
	KeywordLeading  KeywordBoundary = "leading"
	KeywordTrailing KeywordBoundary = "trailing"
	KeywordNone     KeywordBoundary = "none"
)

func (b KeywordBoundary) Description() string {
	switch b {
	case KeywordBoth:
		return "Guard both sides of a semantic keyword"
	case KeywordLeading:
		return "Guard only the leading side of a structural prefix"
	case KeywordTrailing:
		return "Guard only the trailing side of a structural suffix"
	case KeywordNone:
		return "Structural infix without word guards"
	default:
		return ""
	}
}

type Keyword struct {
	Value    string          `yaml:"value" json:"value"`
	Boundary KeywordBoundary `yaml:"boundary" json:"boundary"`
}

const (
	SecretExcludeAnthropic          CheckID = "exclude_anthropic"
	SecretExcludeNumericURLPassword CheckID = "exclude_numeric_url_password"
	SecretExcludeReference          CheckID = "exclude_secret_reference"
	SecretASCIILetterLead           CheckID = "ascii_letter_lead"
	SecretExcludeFunctionCall       CheckID = "exclude_function_call"
	SecretEntropyTokenBoundaries    CheckID = "entropy_token_boundaries"
	SecretUnicodeWordLead           CheckID = "unicode_word_lead"
	SecretUnicodeWordEnd            CheckID = "unicode_word_end"
	SecretUnicodeValueEnd           CheckID = "unicode_value_end"
	SecretCurlWordPrefix            CheckID = "curl_word_prefix"
	SecretContextPhraseLead         CheckID = "context_phrase_lead"
	SecretCLIArgumentLead           CheckID = "cli_argument_lead"
	SecretAzureStorageAccountKey    CheckID = "azure_storage_account_key"
	SecretAzureStorageAccountSAS    CheckID = "azure_storage_account_sas"
	CheckAssignmentValue            CheckID = "assignment_value"
	CheckQuotedBase64Continuation   CheckID = "quoted_base64_continuation"
	ContextOutsideNumberRow         CheckID = "outside_number_row"
)

// PriorityTier is the coarse precedence class of a rule when its findings
// overlap those of another rule. The empty tier is inferred from the rule
// shape at compile time (Rule.EffectiveTier).
type PriorityTier string

const (
	TierInferred   PriorityTier = ""
	TierStructured PriorityTier = "structured"
	TierVendor     PriorityTier = "vendor"
	TierContextual PriorityTier = "contextual"
	TierGeneric    PriorityTier = "generic"
)

// Rank orders the tiers: a higher rank wins an overlap. The inferred tier has
// no rank of its own.
func (t PriorityTier) Rank() int {
	switch t {
	case TierStructured:
		return 400
	case TierVendor:
		return 300
	case TierContextual:
		return 200
	case TierGeneric:
		return 100
	default:
		return 0
	}
}

func (t PriorityTier) Description() string {
	switch t {
	case TierInferred:
		return "Infer the tier from the rule shape"
	case TierStructured:
		return "Parses a complete structure, such as a URI or a DSN"
	case TierVendor:
		return "Matches a vendor-specific or self-describing format"
	case TierContextual:
		return "Relies on a keyword or field context around the value"
	case TierGeneric:
		return "Broad pattern that yields to every other tier"
	default:
		return ""
	}
}

// Tiers returns every tier, the inferred default first.
func Tiers() []PriorityTier {
	return []PriorityTier{TierInferred, TierStructured, TierVendor, TierContextual, TierGeneric}
}

// MergePolicy decides whether overlapping findings of two rules may be joined
// into one span.
type MergePolicy string

const (
	MergeDefault MergePolicy = ""
	MergeAuto    MergePolicy = "auto"
	MergeNone    MergePolicy = "none"
)

func (m MergePolicy) Description() string {
	switch m {
	case MergeDefault:
		return "Same as auto"
	case MergeAuto:
		return "Join overlaps with rules of the same tier, category and entity type"
	case MergeNone:
		return "Never join overlaps; the higher-ranked finding keeps its exact span"
	default:
		return ""
	}
}

// MergePolicies returns every merge policy, the empty default first.
func MergePolicies() []MergePolicy { return []MergePolicy{MergeDefault, MergeAuto, MergeNone} }

// MinPriority and MaxPriority bound Rule.Priority.
const (
	MinPriority = -1000
	MaxPriority = 1000
)
