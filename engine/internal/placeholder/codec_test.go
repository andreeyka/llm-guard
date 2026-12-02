package placeholder

import (
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"regexp"
	"slices"
	"strings"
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
		{"email_local_part", "ada", "[dlp:login:7P-l_po_]"}, {"domain_name", "lab.test", "[dlp:domain:O88xZYid]"}} {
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
	sample := "[dlp:login:7P-l_po_]"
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
	for _, s := range []string{sample, "<GODLP_EMAIL_12345678>", "<GDLP_PII_ABCDEF012345>"} {
		if _, ok := Parse(s); !ok {
			t.Error(s)
		}
	}
	if got := Scan(sample + sample); len(got) != 2 || int(got[1].Span.Start) != len(sample) {
		t.Fatal(got)
	}
}
func TestReadableEnvelopeTypesAndChunks(t *testing.T) {
	labels := map[domain.EntityType]string{
		"city": "city", "timezone": "timezone", "coordinates": "coordinates",
		"email": "email", "email_local_part": "login", "domain_name": "domain", "username": "user",
		"ip_address": "ip", "ip_network": "ip_network", "secret": "secret", "port": "port",
		"path_segment": "path_segment", "phone": "phone", "person_name": "name", "address": "address", "date_of_birth": "birthdate",
		"national_id": "national_id", "tax_id": "tax_id", "business_registration_id": "business_id", "passport": "passport",
		"bank_card": "bank_card", "bank_account": "bank_account", "iban": "iban", "bic": "bic", "card_security_code": "cvv",
		"asset_id": "asset_id", "equipment_name": "equipment",
	}
	expr, err := EnvelopeSyntax()
	if err != nil {
		t.Fatal(err)
	}
	grammar := regexp.MustCompile("^(?:" + expr.String() + ")$")
	if grammar.NumSubexp() != 0 {
		t.Fatal("embedded grammar adds captures")
	}
	for _, kind := range domain.EntityTypes() {
		label, exists := labels[kind]
		if !exists {
			t.Fatal("missing expected label", kind)
		}
		want := "[dlp:" + label + ":AAAAAAAA]"
		tok, err := Format(kind.Category(), kind, [32]byte{})
		if err != nil || string(tok) != want {
			t.Errorf("%s: got %s want %s, error %v", kind, tok, want, err)
		}
		parsed, ok := Parse(want)
		if !ok || parsed.Type != kind || parsed.ID != "AAAAAAAA" || parsed.Category != kind.Category() || parsed.Namespace != domain.NamespaceGo || !grammar.MatchString(want) {
			t.Errorf("parser/grammar mismatch for %s", want)
		}
		for i := 1; i < len(want); i++ {
			if got := IncompleteOwnSuffix("abc" + want[:i]); got != 3 {
				t.Errorf("%s split %d: got %d", kind, i, got)
				break
			}
		}
		if got := IncompleteOwnSuffix(want); int(got) != len(want) {
			t.Errorf("held complete %s", want)
		}
	}
}

func TestReadableScanKeepsTextAndLegacyBoundaries(t *testing.T) {
	parts := []string{"[dlp:login:7P-l_po_]", "[dlp:domain:O88xZYid]", "<GODLP_EMAIL_12345678>", "<GDLP_PII_ABCDEF012345>"}
	prefix := "текст "
	input := prefix + strings.Join(parts, "")
	found := Scan(input)
	if len(found) != len(parts) {
		t.Fatalf("got %d envelopes, want %d", len(found), len(parts))
	}
	pos := len(prefix)
	for i, part := range parts {
		if int(found[i].Span.Start) != pos || int(found[i].Span.End) != pos+len(part) {
			t.Fatalf("wrong offsets: %s %+v", part, found[i])
		}
		pos += len(part)
	}
	bounded, err := ScanBounded(input, len(parts))
	if err != nil || !slices.Equal(found, bounded) {
		t.Fatal("bounded scan disagrees", bounded, err)
	}
	if out, err := ScanBounded(input, len(parts)-1); err == nil || len(out) != 0 {
		t.Fatal("accepted an over-budget scan", out)
	}
	for _, bad := range []string{"[dlp:other:ABCDEFGH]", "[domain:ABCDEFGH]", "[dlp:domain:ab+cdefg]", "[dlp:domain:123456789]", "[Domain:ABCDEFGH]", "[example](url)", "[::1]"} {
		if _, ok := Parse(bad); ok || len(Scan(bad)) > 0 {
			t.Error("captured ordinary text", bad)
		}
		if end := IncompleteOwnSuffix(bad); int(end) != len(bad) {
			t.Error("retained an impossible suffix", bad)
		}
	}
}

func TestParsePrefix(t *testing.T) {
	const marker = "[dlp:domain:O88xZYid]"
	for _, text := range []string{marker, marker + ":8443", marker + strings.Repeat("a", MaxOwnTokenBytes)} {
		got, ok := ParsePrefix(text)
		if !ok || got.Type != domain.EntityTypeDomainName || int(got.Span.Start) != 0 || int(got.Span.End) != len(marker) {
			t.Fatalf("%q: %+v, %v", text, got, ok)
		}
	}
	if _, ok := ParsePrefix("x" + marker); ok {
		t.Fatal("matched at nonzero offset")
	}
}

// envelopeSamples mixes tokens of every grammar branch with near misses,
// adjacent and overlapping starts, and bytes that are not UTF-8.
var envelopeSamples = []string{
	"~gL7P-l_po_~", "~gZ12345678~~gZ12345678~", "<GODLP_EMAIL_12345678>", "<GDLP_PII_ABCDEF012345>",
	"<GDLP_SECRETS_ABCDEF012345_1234567890123456789>", "<GODLP_SECRETS_0123456789ABCDEF0123456789ABCDEF>",
	"[dlp:login:7P-l_po_]", "[dlp:domain:O88xZYid]", "[[dlp:ip:AAAAAAAA]]", "<<GODLP_EMAIL_12345678>>",
	"~~gL7P-l_po_~~", "[dlp:login:7P-l_po_", "<GODLP_EMAIL_1234567>", "~g", "<", "[", "~",
	"a < b && c[i] ~ d", "\xff[dlp:login:7P-l_po_]\xfe", "[dlp:\xc3login:7P-l_po_]",
}

func TestFindEnvelopesEqualsFindAll(t *testing.T) {
	check := func(text string) {
		for _, limit := range []int{-1, 0, 1, 2} {
			want := envelope.FindAllStringSubmatchIndex(text, limit)
			if got := findEnvelopes(text, limit, func(int) bool { return true }); !slices.EqualFunc(got, want, slices.Equal[[]int]) {
				t.Fatalf("%q limit %d: got %v, want %v", text, limit, got, want)
			}
		}
	}
	for _, a := range envelopeSamples {
		check(a)
		for _, b := range envelopeSamples {
			check(a + b)
			check(a + " x " + b)
		}
	}
}

func FuzzFindEnvelopes(f *testing.F) {
	for _, sample := range envelopeSamples {
		f.Add(sample)
	}
	f.Fuzz(func(t *testing.T, text string) {
		want := envelope.FindAllStringSubmatchIndex(text, -1)
		if got := findEnvelopes(text, -1, func(int) bool { return true }); !slices.EqualFunc(got, want, slices.Equal[[]int]) {
			t.Fatalf("%q: got %v, want %v", text, got, want)
		}
	})
}

// ScanMetered charges every byte it reads: the start-byte search and each
// window the grammar is tried on. Near-miss envelopes make the windows
// overlap, so the charge exceeds the text length.
func TestScanMeteredChargesEveryRead(t *testing.T) {
	text := strings.Repeat("<GODLP_EMAIL_AAAAAAA! ~gZ1234567 [dlp:x ", 1<<20/40)
	windows := 0
	for i := 0; i < len(text); i++ {
		if strings.IndexByte(envelopeStarts, text[i]) >= 0 {
			windows += min(len(text)-i, maxTokenBytes)
		}
	}
	limits := domain.DefaultWorkLimits()
	limits.ScanBytes = 1 << 30
	budget, err := domain.NewWorkBudget(limits)
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := ScanMetered(text, 10, budget)
	if err != nil || len(tokens) != 0 {
		t.Fatalf("tokens %v, err %v", tokens, err)
	}
	if used := budget.Used().ScanBytes; used < windows || used < len(text) {
		t.Fatalf("charged %d bytes, the scan read at least %d", used, max(windows, len(text)))
	}
	for _, limit := range []int{1, 64 << 10} {
		limits.ScanBytes = limit
		budget, _ := domain.NewWorkBudget(limits)
		tokens, err := ScanMetered(text+"~gZ12345678~", 10, budget)
		if err == nil || len(tokens) != 0 {
			t.Fatalf("limit %d: tokens %v, err %v", limit, tokens, err)
		}
		if used := budget.Used().ScanBytes; used > limit {
			t.Fatalf("limit %d: used %d", limit, used)
		}
	}
	limits.ScanBytes = 1 << 30
	budget, _ = domain.NewWorkBudget(limits)
	sample := strings.Join(envelopeSamples, " ")
	metered, err := ScanMetered(sample, 64, budget)
	bounded, err2 := ScanBounded(sample, 64)
	if err != nil || err2 != nil || !slices.Equal(metered, bounded) || len(bounded) == 0 {
		t.Fatalf("metered %v %v, bounded %v %v", metered, err, bounded, err2)
	}
}

func TestTildeIsNotAMarker(t *testing.T) {
	for _, c := range "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz" {
		text := "~g" + string(c) + "AbCdEf12~"
		if _, ok := Parse(text); ok || len(Scan(text)) != 0 {
			t.Errorf("recognized %q", text)
		}
	}
	for _, text := range []string{"path ~g", "path ~", "~gDabc12345~"} {
		if got := IncompleteOwnSuffix(text); int(got) != len(text) {
			t.Errorf("retained %q at %d", text, got)
		}
	}
}
