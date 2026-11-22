package placeholder

import (
	"llm-guard/internal/domain"
	"testing"
)

func TestProjectTokenVector(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i)
	}
	for _, tc := range []struct {
		kind           domain.EntityType
		original, want string
	}{
		{"email_local_part", "ada", "~gL7P-l_po_~"}, {"domain_name", "lab.test", "~gDO88xZYid~"}} {
		original, _ := domain.NewSecretText(tc.original)
		value := domain.Value{Category: tc.kind.Category(), Type: tc.kind, Original: original}
		for range 2 {
			got, e := ForValue(domain.NewSessionKey(key), value)
			if string(got) != tc.want || e != nil {
				t.Fatalf("vector: %q %v", got, e)
			}
		}
		other, e := ForValue(domain.NewSessionKey([32]byte{}), value)
		if e != nil || string(other) == tc.want {
			t.Fatal("project key isolation")
		}
	}
}
func TestMarkerGrammar(t *testing.T) {
	sample := "~gL7P-l_po_~"
	for i := 1; i < len(sample); i++ {
		if n := IncompleteOwnSuffix("abc" + sample[:i]); n != 3 {
			t.Errorf("prefix %d at %d", i, n)
		}
	}
	for _, s := range []string{sample, sample + sample, "~/work"} {
		if int(IncompleteOwnSuffix(s)) != len(s) {
			t.Fatal(s)
		}
	}
	for _, s := range []string{sample, "~gZ12345678~", "<GODLP_EMAIL_12345678>", "<GDLP_PII_ABCDEF012345>"} {
		if _, ok := Parse(s); !ok {
			t.Error(s)
		}
	}
	if got := Scan(sample + sample); len(got) != 2 || got[1].Span.Start != 12 {
		t.Fatal(got)
	}
	seen := map[string]bool{}
	for _, kind := range domain.EntityTypes() {
		token, e := Format(kind.Category(), kind, [32]byte{})
		if e != nil || len(token) != 12 || seen[string(token)] {
			t.Fatal(kind, token, e)
		}
		seen[string(token)] = true
		parsed, ok := Parse(string(token))
		if !ok || parsed.Type != kind {
			t.Fatal(kind, parsed)
		}
	}
}
