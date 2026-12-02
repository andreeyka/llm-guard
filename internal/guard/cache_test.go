package guard

import (
	"strings"
	"testing"
	"time"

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
	rule := `{"id":"inventory","category":"PII","action":"enforce","pattern":"INV-[0-9]+","layout":{"value":"$match","parts":[{"hide":{"capture":"$value","type":"asset_id"}}]}}`
	m := fixtureRules(t)
	if _, err := m.SaveRule([]byte(rule), ""); err != nil {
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
	if _, err := m.SaveRule([]byte(`{"id":"inventory","override":true,"pattern":"(unclosed"}`), ""); err == nil || send() != first {
		t.Fatal("unsuccessful reload changed the decision")
	}
	// The exchange pins the policy when it begins, as the body is read: a
	// reload before that applies, and the cache never replays the masking
	// of the previous revision.
	f := flowFor("/v1/responses", body)
	a.Requestheaders(f)
	if _, err := m.SaveRule([]byte(`{"id":"inventory","override":true,"pattern":"NEW-[0-9]+"}`), ""); err != nil {
		t.Fatal(err)
	}
	a.Request(f)
	a.RequestError(f, nil)
	if string(f.Request.Body) != body || send() != body {
		t.Fatal("cache did not respect the policy revision")
	}
}
