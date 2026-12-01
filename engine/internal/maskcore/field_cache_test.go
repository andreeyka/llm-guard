package maskcore

import (
	"context"
	"fmt"
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/detect"
	"github.com/andreeyka/llm-guard/engine/internal/payload"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/protocol"
)

func TestFieldCacheReplay(t *testing.T) {
	c := NewCache(CacheLimits{MaxBytes: 65536, MaxEntries: 10, TTL: time.Hour}, time.Now)
	defer c.Close()
	run := func(rev string, project byte) (domain.WorkLimits, int) {
		t.Helper()
		l := domain.WorkLimits{ScanBytes: 1000000, Tokens: 4096, Candidates: 8192, ItemHashBytes: 4096, FieldHashBytes: 4096, NewTextBytes: 4096, Occurrences: 4096, OutputBytes: 4096}
		b, e := domain.NewWorkBudget(l)
		if e != nil {
			t.Fatal(e)
		}
		turn := Turn{Key: domain.NewSessionKey([32]byte{project}), Cache: c, Revision: rev}
		p := &pass{engine: testEngine(t), mode: domain.Mask, budget: b}
		_, e = turn.maskField(context.Background(), p, protocol.Field{Path: "/p", Text: "ada@lab.test"})
		if e != nil {
			t.Fatal(e)
		}
		turn.PublishCache()
		return b.Used(), len(p.hits)
	}
	cold, n := run("one", 1)
	hot, h := run("one", 1)
	if n != 2 || n != h || cold.NewTextBytes == 0 || hot.NewTextBytes != 0 || hot.Candidates != cold.Candidates || hot.Occurrences != 2 {
		t.Fatal(cold, hot, n, h)
	}
	for _, scope := range []struct {
		rev string
		p   byte
	}{{"two", 1}, {"one", 2}} {
		w, _ := run(scope.rev, scope.p)
		if w.NewTextBytes == 0 {
			t.Fatal("cross-scope hit")
		}
	}
}
func TestCacheAdmissionAndExpiry(t *testing.T) {
	now := time.Unix(1, 0)
	c := NewCache(CacheLimits{MaxBytes: 1024, MaxEntries: 1, TTL: time.Hour}, func() time.Time { return now })
	defer c.Close()
	x := Turn{Cache: c}
	y := Turn{Cache: c}
	a := [32]byte{1}
	b := [32]byte{2}
	x.retain(a, "first", 10)
	if y.cached(a) != nil {
		t.Fatal("unpublished entry visible")
	}
	x.PublishCache()
	if y.cached(a) != "first" {
		t.Fatal("cache miss")
	}
	now = now.Add(time.Hour)
	z := Turn{Cache: c}
	if z.cached(a) != nil {
		t.Fatal("expired hit")
	}
	z.retain(b, "second", 10)
	if z.cached(b) != nil {
		t.Fatal("evicted pinned entry escaped quota")
	}
	y.DiscardCache()
	z.retain(b, "second", 10)
	z.DiscardCache()
	if z.cached(b) != nil {
		t.Fatal("cancel published entry")
	}
}

func TestCacheAccountsForConcurrentReaders(t *testing.T) {
	c := NewCache(CacheLimits{MaxBytes: 1024, MaxEntries: 4, TTL: time.Hour}, time.Now)
	defer c.Close()
	id := [32]byte{1}
	w := Turn{Cache: c}
	w.retain(id, "x", 500)
	w.PublishCache()
	c.mu.Lock()
	initial := c.bytes
	c.mu.Unlock()
	readers := make([]Turn, 16)
	hits := 0
	for i := range readers {
		readers[i].Cache = c
		if readers[i].cached(id) != nil {
			hits++
		}
	}
	if hits == 0 || hits == len(readers) || c.bytes > 1024 {
		t.Fatalf("%d hits, cache accounts for %d bytes", hits, c.bytes)
	}
	for i := range readers {
		readers[i].DiscardCache()
	}
	if c.bytes != initial {
		t.Fatalf("pinned bytes were not released: %d, want %d", c.bytes, initial)
	}
}

func TestFirstReaderFitsFullCache(t *testing.T) {
	c := NewCache(CacheLimits{MaxBytes: 1024, MaxEntries: 2, TTL: time.Hour}, time.Now)
	defer c.Close()
	w := Turn{Cache: c}
	id := [32]byte{1}
	w.retain(id, "value", 256)
	w.retain([32]byte{2}, "other", 256)
	w.PublishCache()
	r := Turn{Cache: c}
	if r.cached(id) != "value" {
		t.Fatal("a full cache cannot serve its first reader")
	}
	r.DiscardCache()
}

func TestCacheAccountsForRuleIdentifiers(t *testing.T) {
	id := strings.Repeat("a", 8192)
	raw := "version: 2\nrules:\n  - id: " + id + "\n    category: PII\n    action: enforce\n    pattern: 'INV-[0-9]+'\n    layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}\n"
	rules, err := catalog.Decode("custom", []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	eng, err := detect.New(catalog.Catalog{Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{`{"input":"INV-42"}`, `{"input":[{"content":"INV-42"}]}`} {
		c := NewCache(CacheLimits{MaxBytes: 4096, MaxEntries: 16, TTL: time.Hour}, time.Now)
		tr := Turn{Cache: c}
		_, err := tr.Mask(t.Context(), eng, domain.Mask, domain.WireFormatOpenAIResponses, []byte(body))
		if err != nil || len(tr.Occurrences) != 1 {
			t.Fatal(err, len(tr.Occurrences))
		}
		tr.PublishCache()

		// Clean syntax fields may be retained; no record containing the large
		// rule identifier may fit into this cache.
		c.mu.Lock()
		for _, entry := range c.entries {
			switch record := entry.value.(type) {
			case *fieldRecord:
				if len(record.result.Findings) != 0 {
					t.Error("oversized rule finding cached")
				}
			case *fragmentRecord:
				if len(record.hits) != 0 {
					t.Error("oversized rule fragment cached")
				}
			default:
				t.Errorf("unexpected cache record %T", record)
			}
		}
		if c.bytes > c.limits.MaxBytes {
			t.Error("cache exceeds its byte limit")
		}
		c.mu.Unlock()
		c.Close()
	}
}

func TestCacheExpiresWhileIdle(t *testing.T) {
	c := NewCache(CacheLimits{MaxBytes: 2048, MaxEntries: 2, TTL: 20 * time.Millisecond}, time.Now)
	defer c.Close()
	w := Turn{Cache: c}
	w.retain([32]byte{}, "sample", 10)
	w.PublishCache()
	// Expiry runs on its own goroutine; wait for it as long as the test may.
	for t.Context().Err() == nil {
		c.mu.Lock()
		size, count := c.bytes, c.count
		c.mu.Unlock()
		if size == 0 && count == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("cache retained an idle entry beyond its TTL")
}

func TestShadowedCacheReplay(t *testing.T) {
	r, err := catalog.DecodeRule([]byte(`id: inventory
category: PII
action: enforce
pattern: INV-[0-9]+
layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	other := r
	other.ID = "other"
	engine, err := detect.New(catalog.Catalog{Rules: []catalog.Rule{r, other}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, body string }{
		{"field", `{"input":"INV-42","instructions":"INV-42"}`},
		{"fragment", `{"input":[{"content":"INV-42"},{"content":"INV-42"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache := cacheForFragments(t)
			before, _ := engine.Costs()
			for run := range 2 {
				tr := Turn{Cache: cache, Budget: &domain.WorkBudget{}}
				_, err := tr.Mask(t.Context(), engine, domain.Mask, domain.WireFormatOpenAIResponses, []byte(tc.body))
				if err != nil || len(tr.Occurrences) != 2 || len(tr.Shadowed) != 1 || tr.Shadowed[0] != (domain.Shadowed{Rule: "other", By: "inventory", Count: 2}) {
					t.Fatalf("run %d: %v, %v", run, tr.Shadowed, err)
				}
				if calls, _ := engine.Costs(); calls != before+3 {
					t.Fatalf("repeated text or syntax was rescanned: %d scans", calls-before)
				}
				tr.PublishCache()
			}
		})
	}
}

func TestShadowedPairLimit(t *testing.T) {
	var pairs []domain.Shadowed
	for i := 70; i >= 0; i-- {
		mergeShadowed(&pairs, []domain.Shadowed{{Rule: "a", By: domain.RuleID(fmt.Sprintf("r%02d", i)), Count: 1}})
	}
	mergeShadowed(&pairs, []domain.Shadowed{{Rule: "a", By: "r00", Count: 4}, {Rule: "z", By: "last", Count: 10}})
	if len(pairs) != 64 || pairs[0].Count != 5 || pairs[63].By != "r63" {
		t.Fatal(pairs)
	}
}

func TestInheritedAliasInsideCompositeFinding(t *testing.T) {
	const text = "contact real@lori.test"
	matcher := payload.NewAliasMatcher(map[domain.Placeholder]domain.EntityType{"lori.test": domain.EntityTypeDomainName})
	found := domain.ScanResult{Findings: []domain.Finding{{RuleID: "custom", Span: domain.Span{Start: 8, End: 22}}}}
	got, err := protectAliasSpans(text, matcher, found, &domain.WorkBudget{})
	if err != nil || len(got.Findings) != 1 || got.Findings[0].Span != (domain.Span{Start: 8, End: 13}) || found.Findings[0].Span.End != 22 {
		t.Fatalf("got %#v, source %#v, err %v", got, found, err)
	}
}

func TestFieldCacheUsesCurrentAliasSnapshot(t *testing.T) {
	engine := testEngine(t)
	cache := cacheForFragments(t)
	before, _ := engine.Costs()
	const body = `{"input":"ada@lab.test"}`
	for _, inherited := range []bool{true, false, true} {
		tr := Turn{Cache: cache, Style: Style{Aliases: true}}
		if inherited {
			if err := tr.Snapshot.Pairs.RememberAlias(domain.EntityTypeDomainName, map[string]string{"lab.test": "source.example"}); err != nil {
				t.Fatal(err)
			}
		}
		out, err := tr.Mask(t.Context(), engine, domain.Mask, domain.WireFormatOpenAIResponses, []byte(body))
		if err != nil || strings.Contains(string(out), "ada@") || strings.Contains(string(out), "@lab.test") != inherited {
			t.Fatalf("inherited %t: %s, %v", inherited, out, err)
		}
		tr.PublishCache()
	}
	if after, _ := engine.Costs(); after != before+2 {
		t.Fatal("the detector rescanned the same field")
	}
}

// The observe-mode pass reads through the cache too, under its own key: a
// repeated body is not rescanned by either engine, and neither engine ever
// receives the other one's findings.
func TestObserveRulesUsesFieldCache(t *testing.T) {
	engine := rulesFrom(t, nil, func(r *catalog.Rule) bool { return r.ID == "email" || r.ID == "bare_domain" })
	observer := engine.Observer()
	if observer == nil || !observer.Observing() || engine.Observing() {
		t.Fatal("bare_domain is expected to be an observe-mode rule")
	}
	cache := cacheForFragments(t)
	const body = `{"input":"write to ada@lab.test, docs at example.org"}`
	enforced, _ := engine.Costs()
	observed, _ := observer.Costs()
	for run := range 3 {
		tr := Turn{Cache: cache, Budget: &domain.WorkBudget{}}
		if _, err := tr.Mask(t.Context(), engine, domain.Mask, domain.WireFormatOpenAIResponses, []byte(body)); err != nil {
			t.Fatal(err)
		}
		tr.PublishCache()
		hits, err := tr.ObserveRules(t.Context(), observer, domain.WireFormatOpenAIResponses, []byte(body), domain.DefaultWorkLimits())
		if err != nil {
			t.Fatal(err)
		}
		if len(tr.Occurrences) != 2 || tr.Occurrences[0].RuleID != "email" {
			t.Fatalf("run %d: masked %+v", run, tr.Occurrences)
		}
		var domains []string
		for _, h := range hits {
			if h.RuleID != "bare_domain" {
				t.Fatalf("run %d: observed %+v", run, h)
			}
			domains = append(domains, body[h.Source.Start:h.Source.End])
		}
		if !slices.Equal(domains, []string{"example.org"}) {
			t.Fatalf("run %d: observed %q", run, domains)
		}
	}
	if calls, _ := engine.Costs(); calls != enforced+2 {
		t.Fatalf("enforced rules scanned the field %d times", calls-enforced)
	}
	if calls, _ := observer.Costs(); calls != observed+2 {
		t.Fatalf("observed rules scanned the field %d times", calls-observed)
	}
}

// Observe-mode records follow the same keys as the enforced ones: the
// rule revision, the project key, the endpoint of a scoped observer and
// the expiry each make the next pass scan again, and a scoped rule never
// replays findings into an endpoint outside its scope.
func TestObserveCacheKeys(t *testing.T) {
	engine := rulesFrom(t, nil, func(r *catalog.Rule) bool {
		if r.ID == "bare_domain" {
			r.Scope = catalog.Scope{Endpoints: []string{"claude"}}
		}
		return r.ID == "email" || r.ID == "bare_domain"
	})
	observer := engine.Observer()
	now := time.Unix(1000, 0)
	cache := NewCache(CacheLimits{MaxBytes: 4 << 20, MaxEntries: 256, TTL: time.Minute}, func() time.Time { return now })
	t.Cleanup(cache.Close)
	const body = `{"input":"docs at example.org"}`
	observe := func(revision string, project byte, endpoint string) (scans int64, domains int) {
		t.Helper()
		before, _ := observer.Costs()
		tr := Turn{Key: domain.NewSessionKey([32]byte{project}), Cache: cache, Revision: revision, Endpoint: endpoint, Budget: &domain.WorkBudget{}}
		hits, err := tr.ObserveRules(t.Context(), observer, domain.WireFormatOpenAIResponses, []byte(body), domain.DefaultWorkLimits())
		if err != nil {
			t.Fatal(err)
		}
		after, _ := observer.Costs()
		return after - before, len(hits)
	}
	for _, step := range []struct {
		name     string
		revision string
		project  byte
		endpoint string
		advance  time.Duration
		scans    int64
		observed int
	}{
		{"first pass", "r1", 1, "claude", 0, 2, 1},
		{"repeat", "r1", 1, "claude", 0, 0, 1},
		{"new revision", "r2", 1, "claude", 0, 2, 1},
		{"other project", "r1", 2, "claude", 0, 2, 1},
		{"outside the scope", "r1", 1, "compatible", 0, 2, 0},
		{"outside the scope, repeat", "r1", 1, "compatible", 0, 0, 0},
		{"after expiry", "r1", 1, "claude", 2 * time.Minute, 2, 1},
	} {
		now = now.Add(step.advance)
		scans, observed := observe(step.revision, step.project, step.endpoint)
		if scans != step.scans || observed != step.observed {
			t.Fatalf("%s: %d scans and %d observed, want %d and %d", step.name, scans, observed, step.scans, step.observed)
		}
	}
}
