package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine/domain"
	"github.com/andreeyka/llm-guard/engine/maskcore"
	"llm-guard/internal/config"
)

// Exercise the Addon's final admission boundary, after Turn.Mask returned
// successfully: the records of a refused request are never published, so the
// same request without a signature is scanned again.
func TestFragmentSignedRequestDiscards(t *testing.T) {
	addon, _ := fixtureAddon(t)
	addon.cache = maskcore.NewCache(maskcore.CacheLimits{MaxBytes: 4 << 20, MaxEntries: 256, TTL: time.Hour}, time.Now)
	t.Cleanup(addon.cache.Close)
	engine := addon.rules.Engine()
	const item = `{"role":"user","content":"ada@lab.test"}`
	body := `{"input":[` + item + `]}`
	flow := flowFor("/v1/responses", body)
	flow.Request.Header.Set("Content-Digest", "sha-256=digest")
	before, _ := engine.Costs()
	addon.Requestheaders(flow)
	addon.Request(flow)
	if string(flow.Request.Body) != body || addon.flow(flow).reason != "signed_body" {
		t.Fatal("rewrote a signed request")
	}
	addon.RequestError(flow, nil)
	signed, _ := engine.Costs()
	if signed == before {
		t.Fatal("the signed request was not scanned")
	}
	unsigned := startTurn(addon, "/v1/responses", body)
	defer addon.RequestError(unsigned, nil)
	if after, _ := engine.Costs(); string(unsigned.Request.Body) == body || after != 2*signed-before {
		t.Fatal("cached an unadmitted signed body")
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
