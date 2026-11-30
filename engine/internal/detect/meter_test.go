package detect

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

func scanBudget(t *testing.T, limit int) *domain.WorkBudget {
	t.Helper()
	l := domain.DefaultWorkLimits()
	l.ScanBytes = limit
	b, err := domain.NewWorkBudget(l)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// meteredMatchers cover each search strategy of the fast matcher: run
// splitting, rune-start indexing, prefix skipping and the full search. Each
// text is mostly bytes the strategy reads and rejects.
var meteredMatchers = []struct {
	name, pattern, text string
	check               func(regexMatcher) bool
}{
	{"runs", `[0-9]{2,}`, "11" + strings.Repeat("x", 1<<20), func(m regexMatcher) bool { return m.alphabet != nil }},
	{"rune starts", `ё[0-9]{2}`, strings.Repeat("я", 1<<19) + "ё12", func(m regexMatcher) bool { return m.runes != nil }},
	{"prefix skip", `ab[0-9]{2}`, strings.Repeat("a", 1<<20) + "ab12", func(m regexMatcher) bool { return m.anchored != nil && m.runes == nil }},
	{"full", `.*z`, strings.Repeat("x", 1<<20) + "z", func(m regexMatcher) bool { return m.anchored == nil && m.alphabet == nil }},
}

// Every byte a search looks at costs budget, rejected bytes included: a
// search over a field reads each of its bytes at least once.
func TestMatcherChargesEveryByte(t *testing.T) {
	for _, tc := range meteredMatchers {
		p := regexp.MustCompile(tc.pattern)
		m, err := compileMatcher(p)
		if err != nil || !tc.check(m) {
			t.Fatalf("%s: fixture uses another strategy", tc.name)
		}
		m.literals = nil
		s := &scratch{validUTF8: true, runeStarts: make([]runeHit, 1)}
		b := scanBudget(t, 1<<30)
		got, err := m.find(tc.text, s, -1, b)
		if err != nil || len(got) != 1 {
			t.Fatalf("%s: %v %v", tc.name, got, err)
		}
		if used := b.Used().ScanBytes; used < len(tc.text) {
			t.Errorf("%s: charged %d bytes for a %d-byte field", tc.name, used, len(tc.text))
		}
	}
}

// A search stops within one chunk of the scan limit. A full-field retry is
// reserved before it runs, so an exhausted budget reads nothing more.
func TestMatcherStopsAtBudget(t *testing.T) {
	for _, tc := range meteredMatchers {
		p := regexp.MustCompile(tc.pattern)
		m, _ := compileMatcher(p)
		for _, limit := range []int{1, 64 << 10} {
			s := &scratch{validUTF8: true, runeStarts: make([]runeHit, 1)}
			b := scanBudget(t, limit)
			got, err := m.find(tc.text, s, -1, b)
			f := b.Failure()
			if err == nil || got != nil || f.Counter != "max_scan_bytes" || f.Used > limit {
				t.Fatalf("%s at %d: got %v, err %v, failure %+v", tc.name, limit, got, err, f)
			}
			if s.examined > limit+scanChunk {
				t.Errorf("%s at %d: regexp read %d bytes", tc.name, limit, s.examined)
			}
		}
	}
}

// Rules over the same field each pay for their own reading: one hundred
// rules that reject a mebibyte cannot fit in three.
func TestEngineChargesRejectedRuns(t *testing.T) {
	var rules []catalog.Rule
	for i := range 100 {
		r, err := catalog.DecodeRule([]byte(fmt.Sprintf("id: runs%d\ncategory: PII\naction: enforce\npattern: '[0-9]{2,}'\nlayout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}\n", i)))
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, r)
	}
	e, err := New(catalog.Catalog{Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	text := "11" + strings.Repeat("x", 1<<20)
	if _, err := e.DetectWithBudget(t.Context(), text, scanBudget(t, 3<<20)); err == nil {
		t.Fatal("100 MiB of run splitting fit in a 3 MiB scan budget")
	}
	b := scanBudget(t, 1<<30)
	got, err := e.DetectWithBudget(t.Context(), text, b)
	if err != nil || len(got.Findings) != 1 || b.Used().ScanBytes < 100*len(text) {
		t.Fatalf("findings %v, used %d, err %v", got.Findings, b.Used().ScanBytes, err)
	}
}

// Near-miss markers make the marker scan read a whole window at each start
// byte. The same field without the start byte costs that much less.
func TestEngineChargesMarkerScan(t *testing.T) {
	e := fixtureEngine(t, "")
	used := func(text string) int {
		b := scanBudget(t, 1<<30)
		if _, err := e.DetectWithBudget(t.Context(), text, b); err != nil {
			t.Fatal(err)
		}
		return b.Used().ScanBytes
	}
	const unit = "<GODLP_EMAIL_AAAAAAA! "
	n := 1 << 20 / len(unit)
	markers := used(strings.Repeat(unit, n))
	plain := used(strings.Repeat("x"+unit[1:], n))
	// A window of up to 64 bytes at each '<', one per 22 bytes of text,
	// is about three times the field; the rules read the two texts alike
	// only roughly, so the test asks for one field length.
	if read := n * len(unit); markers-plain < read {
		t.Fatalf("near-miss markers cost %d more scan bytes than plain text, the scan read about %d", markers-plain, read)
	}
}
