package domain

import (
	"maps"
	"slices"
)

// Category includes read-only Python categories; only PII and Secrets are minted.
type Category string

const (
	CategoryPII             Category = "PII"
	CategorySecrets         Category = "SECRETS"
	CategoryPromptInjection Category = "PROMPT_INJECTION"
	CategoryOutputPolicy    Category = "OUTPUT_POLICY"
)

func (c Category) Description() string {
	switch c {
	case CategoryPII:
		return "Personally identifiable information"
	case CategorySecrets:
		return "Credentials and other secrets"
	case CategoryPromptInjection:
		return "Foreign prompt injection marker"
	case CategoryOutputPolicy:
		return "Foreign output policy marker"
	default:
		return ""
	}
}

func (c Category) Validate() error {
	if c.Description() == "" {
		return &Error{Code: ErrorCodeInvalidCategory}
	}
	return nil
}

// EntityType is semantic identity, independent of the granular detecting RuleID.
type EntityType string

const (
	EntityTypeEmail                  EntityType = "email"
	EntityTypeEmailLocalPart         EntityType = "email_local_part"
	EntityTypePhone                  EntityType = "phone"
	EntityTypePersonName             EntityType = "person_name"
	EntityTypeAddress                EntityType = "address"
	EntityTypeDateOfBirth            EntityType = "date_of_birth"
	EntityTypeNationalID             EntityType = "national_id"
	EntityTypeTaxID                  EntityType = "tax_id"
	EntityTypeBusinessRegistrationID EntityType = "business_registration_id"
	EntityTypePassport               EntityType = "passport"
	EntityTypeBankCard               EntityType = "bank_card"
	EntityTypeBankAccount            EntityType = "bank_account"
	EntityTypeIBAN                   EntityType = "iban"
	EntityTypeBIC                    EntityType = "bic"
	EntityTypeCardSecurityCode       EntityType = "card_security_code"
	EntityTypeIPAddress              EntityType = "ip_address"
	EntityTypeIPNetwork              EntityType = "ip_network"
	EntityTypeUsername               EntityType = "username"
	EntityTypePort                   EntityType = "port"
	EntityTypePathSegment            EntityType = "path_segment"
	EntityTypeAssetID                EntityType = "asset_id"
	EntityTypeEquipmentName          EntityType = "equipment_name"
	EntityTypeDomainName             EntityType = "domain_name"
	EntityTypeCity                   EntityType = "city"
	EntityTypeTimezone               EntityType = "timezone"
	EntityTypeCoordinates            EntityType = "coordinates"
	EntityTypeSecret                 EntityType = "secret"
)

var entityTypeDescriptions = map[EntityType]string{
	EntityTypeEmail:                  "Email address",
	EntityTypeEmailLocalPart:         "Email local part",
	EntityTypePhone:                  "Telephone number",
	EntityTypePersonName:             "Person name",
	EntityTypeAddress:                "Postal or street address",
	EntityTypeDateOfBirth:            "Date of birth",
	EntityTypeNationalID:             "National personal identifier",
	EntityTypeTaxID:                  "Tax identifier",
	EntityTypeBusinessRegistrationID: "Business registration identifier",
	EntityTypePassport:               "Passport identifier",
	EntityTypeBankCard:               "Bank card number",
	EntityTypeBankAccount:            "Bank account number",
	EntityTypeIBAN:                   "International bank account number",
	EntityTypeBIC:                    "Bank identifier code",
	EntityTypeCardSecurityCode:       "Card security code",
	EntityTypeIPAddress:              "IP address",
	EntityTypeIPNetwork:              "IP network",
	EntityTypeUsername:               "Username",
	EntityTypeAssetID:                "Asset identifier",
	EntityTypePort:                   "Network port",
	EntityTypePathSegment:            "File path segment",
	EntityTypeEquipmentName:          "Equipment name",
	EntityTypeDomainName:             "DNS domain name",
	EntityTypeCity:                   "City",
	EntityTypeTimezone:               "Time zone",
	EntityTypeCoordinates:            "Geographic coordinates",
	EntityTypeSecret:                 "Secret value",
}

func (e EntityType) Description() string {
	return entityTypeDescriptions[e]
}

// EntityTypes returns the recognized semantic types in stable order.
func EntityTypes() []EntityType {
	return slices.Sorted(maps.Keys(entityTypeDescriptions))
}

// Category is the mintable wire category for this semantic type.
func (e EntityType) Category() Category {
	switch {
	case e == EntityTypeSecret:
		return CategorySecrets
	case e.Description() != "":
		return CategoryPII
	default:
		return ""
	}
}

func (e EntityType) Validate() error {
	if e.Description() == "" {
		return &Error{Code: ErrorCodeInvalidEntityType}
	}
	return nil
}

// RuleAction is per-rule policy, not a transformation Mode.
type RuleAction string

const (
	Disabled RuleAction = "disabled"
	Enforce  RuleAction = "enforce"
	// Observe finds and records values without masking them, to try a rule
	// on live traffic before it changes what reaches the provider.
	Observe RuleAction = "observe"
)

func (a RuleAction) Description() string {
	switch a {
	case Disabled:
		return "Do not detect this rule"
	case Enforce:
		return "Protect detected values"
	case Observe:
		return "Record detected values without masking them"
	default:
		return ""
	}
}

func (a RuleAction) Validate() error {
	if a.Description() == "" {
		return &Error{Code: ErrorCodeInvalidRuleAction}
	}
	return nil
}

type Mode string

const (
	Mask   Mode = "mask"
	Redact Mode = "redact"
)

func (m Mode) Description() string {
	switch m {
	case Mask:
		return "Replace with reversible placeholders"
	case Redact:
		return "Remove sensitive values irreversibly"
	default:
		return ""
	}
}

func (m Mode) Validate() error {
	if m.Description() == "" {
		return &Error{Code: ErrorCodeInvalidMode}
	}
	return nil
}

type Namespace string

const (
	NamespaceGo     Namespace = "GODLP"
	NamespacePython Namespace = "GDLP"
)

func (n Namespace) Description() string {
	switch n {
	case NamespaceGo:
		return "Go PII Guard placeholder"
	case NamespacePython:
		return "Foreign Python DLP placeholder"
	default:
		return ""
	}
}

func (n Namespace) Validate() error {
	if n.Description() == "" {
		return &Error{Code: ErrorCodeInvalidNamespace}
	}
	return nil
}

// WireFormat describes protected payload protocols, not SDK name aliases.
type WireFormat string

const (
	WireFormatOpenAIChat      WireFormat = "openai-chat"
	WireFormatOpenAIResponses WireFormat = "openai-responses"
	WireFormatOpenAIImage     WireFormat = "openai-image"
	WireFormatOpenAIVideo     WireFormat = "openai-video"
	WireFormatClaude          WireFormat = "claude"
	WireFormatGemini          WireFormat = "gemini"
	WireFormatGeminiCLI       WireFormat = "gemini-cli"
	// WireFormatJSON is any JSON object or array whose every string value is
	// user data: telemetry, cloud tasks and other operations without a model
	// protocol of their own.
	WireFormatJSON WireFormat = "json"
	// WireFormatOTLP* are OpenTelemetry v1 telemetry exports, accepted as JSON
	// objects or binary OTLP protobuf messages.
	WireFormatOTLPLogs    WireFormat = "otlp-logs"
	WireFormatOTLPMetrics WireFormat = "otlp-metrics"
	WireFormatOTLPTraces  WireFormat = "otlp-traces"
)

func (w WireFormat) Description() string {
	switch w {
	case WireFormatOpenAIChat:
		return "OpenAI Chat payload"
	case WireFormatOpenAIResponses:
		return "OpenAI Responses payload"
	case WireFormatOpenAIImage:
		return "OpenAI Image payload"
	case WireFormatOpenAIVideo:
		return "OpenAI Video payload"
	case WireFormatClaude:
		return "Claude payload"
	case WireFormatGemini:
		return "Gemini payload"
	case WireFormatGeminiCLI:
		return "Gemini CLI payload"
	case WireFormatJSON:
		return "JSON document"
	case WireFormatOTLPLogs:
		return "OTLP logs payload"
	case WireFormatOTLPMetrics:
		return "OTLP metrics payload"
	case WireFormatOTLPTraces:
		return "OTLP traces payload"
	default:
		return ""
	}
}

func (w WireFormat) IsOTLP() bool {
	return w == WireFormatOTLPLogs || w == WireFormatOTLPMetrics || w == WireFormatOTLPTraces
}

func (w WireFormat) Validate() error {
	if w.Description() == "" {
		return &Error{Code: ErrorCodeInvalidWireFormat}
	}
	return nil
}

// Span is a half-open byte interval [Start, End) in the original text.
type Span struct {
	Start ByteOffset
	End   ByteOffset
}

type Finding struct {
	RuleID   RuleID
	Category Category
	Type     EntityType
	Span     Span
	Action   RuleAction
	// Lexeme is the dataset entry and form a lexicon rule found.
	Lexeme Lexeme
}

// Lexeme locates a form in a dataset. Entry counts from one, so the zero
// value locates nothing.
type Lexeme struct {
	Entry uint32
	Slot  uint8
}

// Found reports whether the lexeme locates a form.
func (l Lexeme) Found() bool { return l.Entry != 0 }

// Shadowed counts candidates fully covered by a finding of another rule.
type Shadowed struct {
	Rule  RuleID `json:"rule"`
	By    RuleID `json:"by"`
	Count int    `json:"count"`
}

type ScanResult struct {
	// Findings are sorted by span start and have disjoint spans.
	Findings []Finding
	Lost     []Shadowed
}

type Value struct {
	// Rule is the rule that found the value; its mask spec chooses the replacement.
	Rule     RuleID
	Type     EntityType
	Category Category
	Original SecretText
	// Lexeme is the dataset form a lexicon rule found.
	Lexeme Lexeme
	// Structure is set when Original is the text of a structured value.
	Structure Structure
}
