package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"llm-guard/internal/config"
)

// A signed request whose body masking would change is refused after Mask:
// the client learns why and the provider never sees a rewritten body. The
// engine may keep the fragments it masked in its cache (they only replay the
// same deterministic markers); the same request unsigned is masked as usual.
func TestFragmentSignedRequestDiscards(t *testing.T) {
	addon, _ := fixtureAddon(t, func(c *config.Config) {
		c.Cache = &config.CacheConfig{MaxBytes: 4 << 20, MaxEntries: 256, TTL: time.Hour}
	})
	const item = `{"role":"user","content":"ada@lab.test"}`
	body := `{"input":[` + item + `]}`
	flow := flowFor("/v1/responses", body)
	flow.Request.Header.Set("Content-Digest", "sha-256=digest")
	before := addon.RuleCosts().Calls
	addon.Requestheaders(flow)
	addon.Request(flow)
	if string(flow.Request.Body) != body || addon.flow(flow).reason != "signed_body" || flow.Response == nil {
		t.Fatal("rewrote a signed request")
	}
	addon.RequestError(flow, nil)
	if addon.RuleCosts().Calls == before {
		t.Fatal("the signed request was not scanned")
	}
	unsigned := startTurn(addon, "/v1/responses", body)
	defer addon.RequestError(unsigned, nil)
	if string(unsigned.Request.Body) == body || unsigned.Response != nil || !strings.Contains(string(unsigned.Request.Body), "[dlp:login:") {
		t.Fatal("the unsigned request was not masked", string(unsigned.Request.Body))
	}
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
	a := newAddon(t, fixtureConfig(t, func(c *config.Config) {
		c.Cache = &config.CacheConfig{MaxBytes: 65536, MaxEntries: 10, TTL: time.Hour}
	}), m, Services{})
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
	// The exchange pins the policy when it begins, as the body is read: a
	// reload before that applies, and the cache never replays the masking
	// of the previous revision.
	f := flowFor("/v1/responses", body)
	a.Requestheaders(f)
	write(strings.Replace(rule, "INV-", "NEW-", 1))
	if err = m.Reload(); err != nil {
		t.Fatal(err)
	}
	a.Request(f)
	a.RequestError(f, nil)
	if string(f.Request.Body) != body || send() != body {
		t.Fatal("cache did not respect the policy revision")
	}
}
