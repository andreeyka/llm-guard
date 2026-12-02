package detect

import "testing"

// A rejected leftmost match must not hide the full name that starts one word later.
func TestNameWithPatronymicSlides(t *testing.T) {
	g := fixtureEngine(t, "")
	checkParts(t, g, "Клиент Иванов Иван Иванович обратился", "person_name=Иванов", "person_name=Иван", "person_name=Иванович")
	checkParts(t, g, "Звонил Клиент Петров Пётр Петрович вчера", "person_name=Петров", "person_name=Пётр", "person_name=Петрович")
	checkParts(t, g, "Иванов Иван Иванович обратился", "person_name=Иванов", "person_name=Иван", "person_name=Иванович")
}

// libpq keyword/value strings need two distinct keywords; quotes stay public.
func TestLibpqFields(t *testing.T) {
	g := fixtureEngine(t, "")
	for _, single := range []string{"host=localhost", "port=8080", "user=alice", `password = "S3cr3tP4ss99"`, "host=a host=b"} {
		r, err := g.Detect(t.Context(), single)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range r.Findings {
			if f.RuleID == "libpq_fields" {
				t.Errorf("%q parsed as a libpq DSN: %+v", single, r.Findings)
			}
		}
	}
	checkParts(t, g, `host=db.internal port=5432 user=alice password="S3cr3tP4ss99"`,
		"domain_name=db.internal", "port=5432", "username=alice", "secret=S3cr3tP4ss99")
	checkParts(t, g, `user='bob' password='p@ss w0rd'`, "username=bob", "secret=p@ss w0rd")
}

// A structured rule obeys its context dampeners like any other rule.
func TestStructuredRuleContextDampeners(t *testing.T) {
	g := fixtureEngine(t, `version: 3
rules:
- id: test_pair
  category: SECRETS
  action: enforce
  pattern: 'pair=(?P<v>[A-Z]{4}:[0-9]{4})'
  context: $match
  layout: {value: v, format: token_pair, fields: {part: {type: secret}}}
  context_dampeners: [pair=TEST]
`)
	checkParts(t, g, "pair=ABCD:1234", "secret=ABCD", "secret=1234")
	checkParts(t, g, "pair=TEST:1234")
}
