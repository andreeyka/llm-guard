package placeholder

import "github.com/andreeyka/llm-guard/engine/internal/domain"

type wireNames struct {
	legacyCode string
	label      string
}

// Wire names are stable across rule catalog and storage revisions.
var entityNames = map[domain.EntityType]wireNames{
	"email":                    {"E", "email"},
	"email_local_part":         {"L", "login"},
	"city":                     {"y", "city"},
	"timezone":                 {"z", "timezone"},
	"coordinates":              {"g", "coordinates"},
	"domain_name":              {"D", "domain"},
	"username":                 {"U", "user"},
	"ip_address":               {"I", "ip"},
	"ip_network":               {"i", "ip_network"},
	"secret":                   {"S", "secret"},
	"port":                     {"P", "port"},
	"path_segment":             {"F", "path_segment"},
	"phone":                    {"T", "phone"},
	"person_name":              {"N", "name"},
	"address":                  {"A", "address"},
	"date_of_birth":            {"B", "birthdate"},
	"national_id":              {"n", "national_id"},
	"tax_id":                   {"t", "tax_id"},
	"business_registration_id": {"r", "business_id"},
	"passport":                 {"p", "passport"},
	"bank_card":                {"C", "bank_card"},
	"bank_account":             {"a", "bank_account"},
	"iban":                     {"b", "iban"},
	"bic":                      {"c", "bic"},
	"card_security_code":       {"v", "cvv"},
	"asset_id":                 {"J", "asset_id"},
	"equipment_name":           {"e", "equipment"},
}
var codeTypes, labelTypes = func() (map[string]domain.EntityType, map[string]domain.EntityType) {
	codes := make(map[string]domain.EntityType, len(entityNames))
	labels := make(map[string]domain.EntityType, len(entityNames))
	for entity, names := range entityNames {
		if codes[names.legacyCode] != "" || labels[names.label] != "" {
			panic("duplicate placeholder type name")
		}
		codes[names.legacyCode] = entity
		labels[names.label] = entity
	}
	return codes, labels
}()
