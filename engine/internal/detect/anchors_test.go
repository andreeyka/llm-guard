package detect

import (
	"context"
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"math/rand"
	"reflect"
	"regexp"
	"regexp/syntax"
	"strings"
	"testing"
)

func exampleMatch(n *syntax.Regexp, r *rand.Rand) string {
	switch n.Op {
	case syntax.OpLiteral:
		return string(n.Rune)
	case syntax.OpCharClass:
		s := syntax.Inst{Op: syntax.InstRune, Rune: n.Rune}
		sample := []rune("0123456789XYZabcдА._ ,/:[]~#Kſ\n")
		for _, j := range r.Perm(len(sample)) {
			if s.MatchRune(sample[j]) {
				return string(sample[j])
			}
		}
		return string(n.Rune[0])
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return "x"
	case syntax.OpAlternate:
		return exampleMatch(n.Sub[r.Intn(len(n.Sub))], r)
	case syntax.OpCapture:
		return exampleMatch(n.Sub[0], r)
	case syntax.OpConcat:
		var b strings.Builder
		for _, ch := range n.Sub {
			b.WriteString(exampleMatch(ch, r))
		}
		return b.String()
	case syntax.OpPlus, syntax.OpRepeat, syntax.OpStar, syntax.OpQuest:
		lo, hi := 0, 3
		switch n.Op {
		case syntax.OpPlus:
			lo = 1
		case syntax.OpRepeat:
			lo, hi = n.Min, n.Max
		case syntax.OpQuest:
			hi = 1
		}
		if hi < 0 || hi > lo+2 {
			hi = lo + 2
		}
		var b strings.Builder
		for j := lo + r.Intn(hi-lo+1); j > 0; j-- {
			b.WriteString(exampleMatch(n.Sub[0], r))
		}
		return b.String()
	}
	return ""
}

func TestAnchorParity(t *testing.T) {
	c, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(77483))
	texts := []string{"", "foo@example.test, 127.0.0.1:42 user@host:/tmp$ ~gLabcdefgh~@[dlp:domain:abcdefgh]", "aаA:45\n1010011111q 12_a\t foo:222222 ![abc:80]:44", "адрес: г. Пермь, ул. Лесная 8, офис ABC2, кв. 4! Петля 34к2", "Садовая улицу2, Пруд 45а, подъезд 3. Ш\u202fТест\u00853", "AKIA0000000000000000 ipv6 ::ffff:127.0.0.1 GHſ foo@K.ſs имена", "x\xff@example.org"}
	var merged strings.Builder
	for _, r := range e.rules {
		for _, p := range []*regexp.Regexp{r.pattern, r.opaquePattern} {
			if p == nil {
				continue
			}
			n, err := syntax.Parse(p.String(), syntax.Perl)
			if err != nil {
				t.Fatal(err)
			}
			for k := 0; k < 4; k++ {
				x := exampleMatch(n, rng)
				if k < 2 {
					texts = append(texts, "x!"+x+"!y")
				} else {
					merged.WriteString(x)
					merged.WriteString("# /\n")
				}
			}
		}
	}
	texts = append(texts, merged.String())
	chunks := strings.Fields("fox - : @ [ ] 8a 001 432 2a :: ::8 É ſ K aa. 1.awk к д. ул пр. переулок подъезд \u2007 офис ABC [[aa]] {x} [dlp:port:abcdefgh] [dlp:login:abcdefgh] x@y.us ~gLabcdefgh~")
	for i := 0; i < 70; i++ {
		var b strings.Builder
		for n := 5 + rng.Intn(60); n > 0; n-- {
			b.WriteString(chunks[rng.Intn(len(chunks))])
			if rng.Intn(6) == 1 {
				b.WriteString(" ")
			}
		}
		texts = append(texts, b.String())
	}
	count, optimized, positive := 0, 0, map[string]bool{}
	for ti, text := range texts {
		s, err := e.prepare(text, &domain.WorkBudget{})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range e.rules {
			for _, v := range []struct {
				p *regexp.Regexp
				a *anchorPlan
			}{{r.pattern, r.anchorPlan}, {r.opaquePattern, r.opaqueAnchor}} {
				if v.p == nil {
					continue
				}
				want := v.p.FindAllStringSubmatchIndex(text, -1)
				for _, limit := range []int{-1, 1, 3} {
					var got [][]int
					ok := false
					if v.a != nil && s.validUTF8 {
						got, ok, err = v.a.find(text, s, limit, &domain.WorkBudget{})
						if err != nil {
							t.Fatal(err)
						}
					}
					if !ok {
						got = v.p.FindAllStringSubmatchIndex(text, limit)
					} else {
						optimized++
						if len(got) > 0 {
							positive[string(r.rule.ID)] = true
						}
					}
					exp := want
					if limit > 0 && limit < len(want) {
						exp = want[:limit]
					}
					if !reflect.DeepEqual(got, exp) {
						t.Fatalf("source %s opaque=%v case=%d input bytes=%d sample %q limit %d want %v got %v", r.rule.ID, v.p == r.opaquePattern, ti, len(text), text[:min(120, len(text))], limit, exp, got)
					}
					count++
				}
			}
		}
		e.pool.Put(s)
	}
	if optimized == 0 || len(positive) < 20 {
		t.Errorf("insufficient verified plans: %d successful rules, %d comparisons", len(positive), optimized)
	}
	t.Logf("%d verified raw-index comparisons, %d successful rules", count, len(positive))
}

// Anchor plans read fewer bytes than the stock matcher, so the scanned bytes
// differ by design. Findings, errors and every other counter must agree
// whenever neither side ran out of scan budget.
func TestAnchorBudgetParity(t *testing.T) {
	c, _ := catalog.Load()
	opt, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	stock, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	for i := range stock.rules {
		stock.rules[i].anchorPlan = nil
		stock.rules[i].opaqueAnchor = nil
	}
	count := 0
	for _, v := range []string{"дом: адрес ул. Длинная 12, офис A4, кв 2. foo@bar.xyz host:443", "[dlp:login:abcdefgh]@host.org ~gDabcdefgh~:80; 010.09.18.42/24", string([]byte{255}) + "@a.co", "#" + strings.Repeat("x", 8100) + ":443"} {
		for _, q := range [][3]int{{1, 1, 1}, {(len(v) + 1) * 3, 1, 3}, {(len(v) + 1) * 9, 25, 500}, {1 << 26, 4096, 1}, {1 << 26, 4096, 8}, {1 << 26, 4096, 8192}} {
			l := domain.DefaultWorkLimits()
			l.ScanBytes, l.Tokens, l.Candidates = q[0], q[1], q[2]
			a, _ := domain.NewWorkBudget(l)
			b, _ := domain.NewWorkBudget(l)
			x, xe := stock.DetectWithBudget(context.Background(), v, a)
			y, ye := opt.DetectWithBudget(context.Background(), v, b)
			if a.Failure().Counter == "max_scan_bytes" || b.Failure().Counter == "max_scan_bytes" {
				continue
			}
			ua, ub := a.Used(), b.Used()
			ua.ScanBytes, ub.ScanBytes = 0, 0
			if !reflect.DeepEqual(x, y) || !reflect.DeepEqual(xe, ye) || ua != ub || a.Failure() != b.Failure() {
				t.Fatal("integrated budget mismatch", l)
			}
			count++
		}
	}
	t.Log("complete WorkBudget/findings/error comparisons", count)
}

func TestAnchorFallback(t *testing.T) {
	c, _ := catalog.Load()
	for _, r := range c.Rules {
		if r.ID != "explicit_host_port" {
			continue
		}
		e, err := New(catalog.Catalog{Rules: []catalog.Rule{r}})
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range []string{strings.Repeat("x", 5000) + ":443", strings.Repeat("foo:123 #! ", anchorWindowCap+1)} {
			s, err := e.prepare(text, &domain.WorkBudget{})
			if err != nil {
				t.Fatal(err)
			}
			p := e.rules[0].anchorPlan
			if !s.anchored[p.id].fallback {
				t.Fatal("cap must preserve stock behavior")
			}
			_, ok, err := p.find(text, s, 8, &domain.WorkBudget{})
			if err != nil {
				t.Fatal(err)
			}
			if ok {
				t.Fatal("fallback returned a partial result")
			}
			e.pool.Put(s)
		}
	}
}

func measuredBudget(t *testing.T, verification int) *domain.WorkBudget {
	t.Helper()
	limits := domain.DefaultWorkLimits()
	limits.ScanBytes = verification
	b, err := domain.NewWorkBudget(limits)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAnchorFallbackChargesWork(t *testing.T) {
	pattern := regexp.MustCompile("xx")
	matcher, err := compileMatcher(pattern)
	if err != nil {
		t.Fatal(err)
	}
	rule := compiledRule{pattern: pattern, matcher: matcher, anchorPlan: &anchorPlan{id: 0, pattern: pattern}}
	text := "a xx b ::xx::"
	// The first window contains a complete match. The second touches an
	// artificial boundary, so the fast matcher retries the original field.
	const firstEnd, secondStart, secondEnd = 5, 9, 12
	windowCost := firstEnd + 1 + secondEnd - secondStart + 1
	probe := measuredBudget(t, 1<<20)
	s := &scratch{validUTF8: true, anchored: []anchorHits{{windows: []searchWindow{{0, firstEnd}, {secondStart, secondEnd}}}}}
	want, err := rule.findMatches(text, false, s, 100, probe)
	if err != nil || !reflect.DeepEqual(want, pattern.FindAllStringSubmatchIndex(text, -1)) {
		t.Fatalf("fixture: %v %v", want, err)
	}
	// The retry looks at every byte at least once and, with a two-byte
	// pattern, at most a few times.
	retry := probe.Used().ScanBytes - windowCost
	if retry < len(text) || retry > 3*len(text) {
		t.Fatalf("retry charged %d bytes for a %d-byte field", retry, len(text))
	}
	needed := windowCost + retry
	for _, limit := range []int{needed - 1, needed} {
		b := measuredBudget(t, limit)
		s := &scratch{validUTF8: true, anchored: []anchorHits{{windows: []searchWindow{{0, firstEnd}, {secondStart, secondEnd}}}}}
		got, err := rule.findMatches(text, false, s, 100, b)
		if limit < needed {
			if f := b.Failure(); err == nil || got != nil || f.Counter != "max_scan_bytes" || f.Used+f.Requested <= limit {
				t.Fatalf("fallback at limit %d: %+v, err %v, got %v", limit, f, err, got)
			}
		} else if err != nil || !reflect.DeepEqual(got, want) || b.Used().ScanBytes != needed {
			t.Fatalf("exact budget %d: used %d, got %v, err %v", needed, b.Used().ScanBytes, got, err)
		}
	}
}

func TestAnchorChangedRuleAndPrepass(t *testing.T) {
	source := `version: 4
rules:
  - id: address_cyrillic
    action: enforce
    category: PII
    pattern: '(?m)^[[:upper:]]{2}$'
    keywords: [{value: keyword, boundary: both}]
    layout: {value: $match, parts: [{hide: {capture: $value, type: address}}]}`
	rs, err := catalog.Decode("fixture", []byte(source))
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(catalog.Catalog{Rules: rs})
	if err != nil {
		t.Fatal(err)
	}
	if e.rules[0].anchorPlan != nil {
		t.Fatal("line boundaries must be evaluated on the full field")
	}
	text := "keyword: привет\nAB\n"
	checkParts(t, e, text, "address=AB")
	b := measuredBudget(t, 1<<18)
	got, err := e.DetectWithBudget(context.Background(), text, b)
	if err != nil || len(got.Findings) != 1 || b.Used().NewTextBytes != len(text)+1 || b.Used().ScanBytes <= len(text)+1 {
		t.Fatalf("finding or prepass cost missing: used %+v err %v", b.Used(), err)
	}
	short := measuredBudget(t, b.Used().ScanBytes-1)
	if _, err = e.DetectWithBudget(context.Background(), text, short); err == nil {
		t.Fatal("verification must stop at one unit below the observed cost")
	}
}

func TestMeasuredAllowlistVerification(t *testing.T) {
	var counts []int
	for _, allow := range []bool{false, true} {
		rule := `version: 4
rules:
  - id: review_rule
    category: PII
    action: enforce
    pattern: '[a-z]+'
    layout: {value: $match, parts: [{hide: {capture: $value, type: address}}]}
`
		if allow {
			rule += "    allowlist: ['.*[XYZ]']\n"
		}
		rs, err := catalog.Decode("review", []byte(rule))
		if err != nil {
			t.Fatal(err)
		}
		e, err := New(catalog.Catalog{Rules: rs})
		if err != nil {
			t.Fatal(err)
		}
		b := measuredBudget(t, 1<<24)
		r, err := e.DetectWithBudget(t.Context(), strings.Repeat("a", 8192), b)
		if err != nil || len(r.Findings) != 1 {
			t.Fatal(err, len(r.Findings))
		}
		counts = append(counts, b.Used().ScanBytes)
	}
	t.Log(counts)
	if counts[1] != counts[0]+8193 {
		t.Fatal("allowlist verification of the matched field incurred no scan cost")
	}
}
