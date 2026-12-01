package placeholder

import "github.com/andreeyka/llm-guard/engine/internal/domain"

type wireNames struct {
	label string
}

// Wire names are stable across rule catalog and storage revisions.
var entityNames = map[domain.EntityType]wireNames{
	"email":                    {"email"},
	"email_local_part":         {"login"},
	"city":                     {"city"},
	"timezone":                 {"timezone"},
	"coordinates":              {"coordinates"},
	"domain_name":              {"domain"},
	"username":                 {"user"},
	"ip_address":               {"ip"},
	"ip_network":               {"ip_network"},
	"secret":                   {"secret"},
	"port":                     {"port"},
	"path_segment":             {"path_segment"},
	"phone":                    {"phone"},
	"person_name":              {"name"},
	"address":                  {"address"},
	"date_of_birth":            {"birthdate"},
	"national_id":              {"national_id"},
	"tax_id":                   {"tax_id"},
	"business_registration_id": {"business_id"},
	"passport":                 {"passport"},
	"bank_card":                {"bank_card"},
	"bank_account":             {"bank_account"},
	"iban":                     {"iban"},
	"bic":                      {"bic"},
	"card_security_code":       {"cvv"},
	"asset_id":                 {"asset_id"},
	"equipment_name":           {"equipment"},
}
var labelTypes = func() map[string]domain.EntityType {
	labels := make(map[string]domain.EntityType, len(entityNames))
	for entity, names := range entityNames {
		if labels[names.label] != "" {
			panic("duplicate placeholder type name")
		}
		labels[names.label] = entity
	}
	return labels
}()
