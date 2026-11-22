package placeholder

import "llm-guard/internal/domain"

var entityCodes = map[domain.EntityType]string{
	"email":                    "E",
	"email_local_part":         "L",
	"domain_name":              "D",
	"username":                 "U",
	"ip_address":               "I",
	"ip_network":               "i",
	"secret":                   "S",
	"port":                     "P",
	"path_segment":             "F",
	"phone":                    "T",
	"person_name":              "N",
	"address":                  "A",
	"date_of_birth":            "B",
	"national_id":              "n",
	"tax_id":                   "t",
	"business_registration_id": "r",
	"passport":                 "p",
	"bank_card":                "C",
	"bank_account":             "a",
	"iban":                     "b",
	"bic":                      "c",
	"card_security_code":       "v",
	"asset_id":                 "J",
	"equipment_name":           "e",
}
var codeTypes = func() map[string]domain.EntityType {
	m := make(map[string]domain.EntityType, len(entityCodes))
	for t, c := range entityCodes {
		m[c] = t
	}
	return m
}()
