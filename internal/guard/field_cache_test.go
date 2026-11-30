package guard

import (
	"context"
	"fmt"
	"github.com/andreeyka/llm-guard/engine/catalog"
	"github.com/andreeyka/llm-guard/engine/detect"
	"github.com/andreeyka/llm-guard/engine/payload"
	"llm-guard/internal/rulesmgr"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine/domain"
	"github.com/andreeyka/llm-guard/engine/protocol"
	"llm-guard/internal/config"
)

func TestFieldCacheReplay(t *testing.T) {
	a, _ := fixtureAddon(t)
	c := newMaskCache(config.CacheConfig{MaxBytes: 65536, MaxEntries: 10, TTL: time.Hour}, time.Now)
	defer c.close()
	run := func(rev string, project byte) (domain.WorkLimits, int) {
		t.Helper()
		l := domain.WorkLimits{ScanBytes: 1000000, Tokens: 4096, Candidates: 8192, ItemHashBytes: 4096, FieldHashBytes: 4096, NewTextBytes: 4096, Occurrences: 4096, OutputBytes: 4096}
		b, e := domain.NewWorkBudget(l)
		if e != nil {
			t.Fatal(e)
		}
		turn := Turn{Key: domain.NewSessionKey([32]byte{project}), cache: c, revision: rev}
		p := &pass{engine: a.rules.Engine(), mode: domain.Mask, budget: b}
		_, e = turn.maskField(context.Background(), p, protocol.Field{Path: "/p", Text: "ada@lab.test"})
		if e != nil {
			t.Fatal(e)
		}
		turn.publishCache()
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
	c := newMaskCache(config.CacheConfig{MaxBytes: 1024, MaxEntries: 1, TTL: time.Hour}, func() time.Time { return now })
	defer c.close()
	x := Turn{cache: c}
	y := Turn{cache: c}
	a := [32]byte{1}
	b := [32]byte{2}
	x.retain(a, "first", 10)
	if y.cached(a) != nil {
		t.Fatal("unpublished entry visible")
	}
	x.publishCache()
	if y.cached(a) != "first" {
		t.Fatal("cache miss")
	}
	now = now.Add(time.Hour)
	z := Turn{cache: c}
	if z.cached(a) != nil {
		t.Fatal("expired hit")
	}
	z.retain(b, "second", 10)
	if z.cached(b) != nil {
		t.Fatal("evicted pinned entry escaped quota")
	}
	y.discardCache()
	z.retain(b, "second", 10)
	z.discardCache()
	if z.cached(b) != nil {
		t.Fatal("cancel published entry")
	}
}

func TestCacheAccountsForConcurrentReaders(t *testing.T) {
	c := newMaskCache(config.CacheConfig{MaxBytes: 1024, MaxEntries: 4, TTL: time.Hour}, time.Now)
	defer c.close()
	id := [32]byte{1}
	w := Turn{cache: c}
	w.retain(id, "x", 500)
	w.publishCache()
	c.mu.Lock()
	initial := c.bytes
	c.mu.Unlock()
	readers := make([]Turn, 16)
	hits := 0
	for i := range readers {
		readers[i].cache = c
		if readers[i].cached(id) != nil {
			hits++
		}
	}
	if hits == 0 || hits == len(readers) || c.bytes > 1024 {
		t.Fatalf("%d hits, cache accounts for %d bytes", hits, c.bytes)
	}
	for i := range readers {
		readers[i].discardCache()
	}
	if c.bytes != initial {
		t.Fatalf("pinned bytes were not released: %d, want %d", c.bytes, initial)
	}
}

func TestFirstReaderFitsFullCache(t *testing.T) {
	c := newMaskCache(config.CacheConfig{MaxBytes: 1024, MaxEntries: 2, TTL: time.Hour}, time.Now)
	defer c.close()
	w := Turn{cache: c}
	id := [32]byte{1}
	w.retain(id, "value", 256)
	w.retain([32]byte{2}, "other", 256)
	w.publishCache()
	r := Turn{cache: c}
	if r.cached(id) != "value" {
		t.Fatal("a full cache cannot serve its first reader")
	}
	r.discardCache()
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
		c := newMaskCache(config.CacheConfig{MaxBytes: 4096, MaxEntries: 16, TTL: time.Hour}, time.Now)
		tr := Turn{cache: c}
		_, err := tr.Mask(t.Context(), eng, domain.Mask, domain.WireFormatOpenAIResponses, []byte(body))
		if err != nil || len(tr.Occurrences) != 1 {
			t.Fatal(err, len(tr.Occurrences))
		}
		tr.publishCache()
		count := c.count
		c.close()
		if count != 0 {
			t.Fatalf("record with an 8 KiB rule id stored in a 4 KiB cache: %d", count)
		}
	}
}

func TestCacheExpiresWhileIdle(t *testing.T) {
	c := newMaskCache(config.CacheConfig{MaxBytes: 2048, MaxEntries: 2, TTL: 20 * time.Millisecond}, time.Now)
	defer c.close()
	w := Turn{cache: c}
	w.retain([32]byte{}, "sample", 10)
	w.publishCache()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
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
func TestCacheCatalogReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "custom.yaml")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	rule := "version: 2\nrules:\n  - id: inventory\n    category: PII\n    action: enforce\n    pattern: 'INV-[0-9]+'\n    layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}\n"
	write(rule)
	m, err := rulesmgr.New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	a, h := fixtureAddon(t)
	cfg := a.cfg
	cfg.Cache = &config.CacheConfig{MaxBytes: 65536, MaxEntries: 10, TTL: time.Hour}
	a = New(cfg, m, h, domain.SessionKey{})
	defer a.Close()
	body := `{"input":[{"content":"INV-42"}]}`
	send := func() string {
		f := startTurn(a, "/v1/responses", body)
		defer a.RequestError(f, nil)
		return string(f.Request.Body)
	}
	first := send()
	if first == body {
		t.Fatal("custom rule missed")
	}
	write("broken: true")
	if err = m.Reload(); err == nil || send() != first {
		t.Fatal("unsuccessful reload changed the decision")
	}
	f := flowFor("/v1/responses", body)
	a.Requestheaders(f)
	write(strings.Replace(rule, "INV-", "NEW-", 1))
	if err = m.Reload(); err != nil {
		t.Fatal(err)
	}
	a.Request(f)
	a.RequestError(f, nil)
	if string(f.Request.Body) != first || send() != body {
		t.Fatal("cache did not respect the request policy snapshot")
	}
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
				tr := Turn{cache: cache, budget: &domain.WorkBudget{}}
				_, err := tr.Mask(t.Context(), engine, domain.Mask, domain.WireFormatOpenAIResponses, []byte(tc.body))
				if err != nil || len(tr.Occurrences) != 2 || len(tr.Shadowed) != 1 || tr.Shadowed[0] != (domain.Shadowed{Rule: "other", By: "inventory", Count: 2}) {
					t.Fatalf("run %d: %v, %v", run, tr.Shadowed, err)
				}
				if calls, _ := engine.Costs(); calls != before+1 {
					t.Fatal("repeated text was rescanned")
				}
				tr.publishCache()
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
	a, _ := fixtureAddon(t)
	engine := a.rules.Engine()
	cache := cacheForFragments(t)
	before, _ := engine.Costs()
	const body = `{"input":"ada@lab.test"}`
	for _, inherited := range []bool{true, false, true} {
		tr := Turn{cache: cache, Style: Style{Aliases: true}}
		if inherited {
			if err := tr.Snapshot.Pairs.RememberAlias(domain.EntityTypeDomainName, map[string]string{"lab.test": "source.example"}); err != nil {
				t.Fatal(err)
			}
		}
		out, err := tr.Mask(t.Context(), engine, domain.Mask, domain.WireFormatOpenAIResponses, []byte(body))
		if err != nil || strings.Contains(string(out), "ada@") || strings.Contains(string(out), "@lab.test") != inherited {
			t.Fatalf("inherited %t: %s, %v", inherited, out, err)
		}
		tr.publishCache()
	}
	if after, _ := engine.Costs(); after != before+1 {
		t.Fatal("the detector rescanned the same field")
	}
}
