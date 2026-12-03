package config

import (
	"github.com/andreeyka/llm-guard/engine"
	"strings"
	"testing"
	"time"
)

func TestConfig(t *testing.T) {
	cfg, e := Read(strings.NewReader("{}"))
	if e != nil || cfg.Listen != "127.0.0.1:8080" || cfg.State.TTL != 24*time.Hour || cfg.MaxBodyBytes != 33554432 {
		t.Fatal(cfg, e)
	}
	if cfg.DataDir != ".llm-guard" || len(cfg.RuleSets) != 0 || len(cfg.Bootstrap.GroupActions) != 0 {
		t.Fatal(cfg)
	}
	for _, bad := range []string{"state: {session_ttl: 0s}", "bootstrap: {mode: mask}", "bootstrap: {profile: audit-only}", "bootstrap: {profile: other}", "max_body_bytes: 0", "bad: field", "listen: ':8080'",
		"mode: mask", "rules: {console: write}", "on_unsupported: block", "data_dir: ''"} {
		if _, err := Read(strings.NewReader(bad)); err == nil {
			t.Fatal("accepted", bad)
		}
	}
	if k, e := ProjectKey(""); e != nil || k != nil {
		t.Fatal("an absent key is generated under data_dir", k, e)
	}
	if _, e := ProjectKey("short"); e == nil {
		t.Fatal("invalid key accepted")
	}
}

func TestUnsupportedPolicy(t *testing.T) {
	if c, err := Read(strings.NewReader("{}")); err != nil || c.Bootstrap.OnUnsupported != UnsupportedBlock {
		t.Fatalf("default policy %q, err %v", c.Bootstrap.OnUnsupported, err)
	}
	for _, p := range []string{"pass", "block", "other"} {
		c, err := Read(strings.NewReader("bootstrap: {on_unsupported: " + p + "}"))
		if (err == nil) != (p != "other") || err == nil && c.Bootstrap.OnUnsupported != p {
			t.Errorf("policy %s, err %v", p, err)
		}
	}
}

func TestProviderCredentialsPolicy(t *testing.T) {
	if c, err := Read(strings.NewReader("{}")); err != nil || c.Bootstrap.ProviderCredentials != "allow" {
		t.Fatalf("default policy %q, err %v", c.Bootstrap.ProviderCredentials, err)
	}
	for _, p := range []string{"allow", "block", "mask"} {
		c, err := Read(strings.NewReader("bootstrap: {provider_credentials: " + p + "}"))
		if (err == nil) != (p != "mask") || err == nil && c.Bootstrap.ProviderCredentials != p {
			t.Errorf("policy %s, err %v", p, err)
		}
	}
}

func TestJournalConfiguration(t *testing.T) {
	cfg, e := Read(strings.NewReader("{}"))
	if e != nil || !cfg.Journal.Enabled || !cfg.Journal.StoreBodies || !cfg.Journal.StoreOriginals || cfg.Admin.Listen != "127.0.0.1:9081" || time.Duration(cfg.Journal.TTL) != 30*24*time.Hour {
		t.Fatal(cfg, e)
	}
	cfg, e = Read(strings.NewReader("journal: {ttl: 7d, store_originals: false}"))
	if e != nil || cfg.Journal.StoreOriginals || time.Duration(cfg.Journal.TTL) != 7*24*time.Hour {
		t.Fatal(cfg, e)
	}
	cfg, e = Read(strings.NewReader("journal: {enabled: false, store_bodies: false}"))
	if e != nil || cfg.Journal.Enabled || cfg.Journal.StoreBodies || !cfg.Journal.StoreOriginals {
		t.Fatal(cfg, e)
	}
	for _, s := range []string{"journal: {ttl: 0d}", "journal: {ttl: 999999999d}", "admin: {listen: '0.0.0.0:9081'}"} {
		if _, e = Read(strings.NewReader(s)); e == nil {
			t.Fatal("accepted", s)
		}
	}
}

func TestWorkConfigDefaultsAndOverrides(t *testing.T) {
	c, err := Read(strings.NewReader("work: {max_candidates: {per_kib: 300}, max_occurrences: 1000}\nmax_body_bytes: 1048576"))
	want := engine.DefaultBudget()
	want.Candidates.PerKiB, want.Occurrences, want.MaxBodyBytes, want.MaxPendingStreamBytes = 300, 1000, 1<<20, 1<<20
	if err != nil || c.Budget() != want {
		t.Fatal(c.Budget(), err)
	}
	if c, err := Read(strings.NewReader("{}")); err != nil || c.Budget() != engine.DefaultBudget() {
		t.Fatal("factory budget differs from engine.DefaultBudget", c.Budget(), err)
	}
	for _, bad := range []string{
		"work: {max_scan_bytes: {base: 0}}", "work: {max_candidates: {hard_cap: 1}}", "work: {max_candidates: {per_kib: -1}}",
		"work: {max_input_tokens: -1}", "work: {max_occurrences: 0}", "work: {max_new_text_bytes: 999999999999999999999}",
		"work: {extra: 1}", "work: {max_scan_bytes: {extra: 1}}", "cache: {max_bytes: 1}",
	} {
		if _, err := Read(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// Keys of the removed absolute and legacy budget explain their replacement.
func TestRemovedWorkKeys(t *testing.T) {
	for bad, hint := range map[string]string{
		"work: {accounting: measured}":    "work.accounting was removed",
		"work: {accounting: legacy}":      "work.accounting was removed",
		"work: {max_scan_bytes: 1048576}": "work.max_scan_bytes is now a size-scaled limit",
		"work:\n  max_candidates: 16384":  "work.max_candidates is now a size-scaled limit",
	} {
		_, err := Read(strings.NewReader(bad))
		if err == nil || !strings.Contains(err.Error(), hint) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestPublicExposure(t *testing.T) {
	const tls = "tls: {cert_file: c.pem, key_file: k.pem}\n"
	c, err := Read(strings.NewReader(tls + "listen: 0.0.0.0:8443\nadmin: {listen: '0.0.0.0:9443'}\n"))
	if err != nil || !c.Public() || len(c.Egress.Ports) != 1 || c.Egress.Ports[0] != 443 || len(c.Egress.AllowCIDRs) != 0 {
		t.Fatal(c.Egress, err)
	}
	c, err = Read(strings.NewReader(tls + "egress: {ports: [443, 8443], allow_cidrs: ['10.20.0.0/16', 'fd00::/8']}\n"))
	if err != nil || len(c.Egress.Ports) != 2 || len(c.Egress.AllowCIDRs) != 2 {
		t.Fatal(c.Egress, err)
	}
	if c, err := Read(strings.NewReader("{}")); err != nil || c.Public() {
		t.Fatal("local mode by default", err)
	}
	for _, bad := range []string{
		"listen: 0.0.0.0:8443\n",
		"egress: {ports: [443]}\n",
		"tls: {cert_file: c.pem}\n",
		"tls: {key_file: k.pem}\n",
		tls + "listen: 0.0.0.0:8443\nadmin: {listen: '0.0.0.0:8443'}\n",
		tls + "egress: {ports: [0]}\n",
		tls + "egress: {ports: [70000]}\n",
		tls + "egress: {allow_cidrs: ['10.0.0.1']}\n",
		tls + "listen: not-an-address\n",
		tls + "egress: {extra: 1}\n",
	} {
		if _, err := Read(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := Read(strings.NewReader(tls + "listen: 0.0.0.0:8443\nadmin: {listen: '0.0.0.0:8443'}\njournal: {enabled: false}\n")); err != nil {
		t.Fatal("without the journal there is no admin listener to clash with", err)
	}
}

func TestACMEIPConfiguration(t *testing.T) {
	public := "tls: {acme_ip: {ip: 9.9.9.9}}\nlisten: '0.0.0.0:8080'\nadmin: {listen: '0.0.0.0:443'}\n"
	c, err := Read(strings.NewReader(public))
	if err != nil || !c.Public() {
		t.Fatal(c.TLS, err)
	}
	a := c.TLS.ACMEIP
	if a.Directory != LetsEncryptDirectory || a.Profile != "shortlived" || a.CacheDir != ".llm-guard-tls" || a.RenewBefore != 72*time.Hour || a.RetryMin != 5*time.Minute || a.RetryMax != time.Hour {
		t.Fatalf("defaults %+v", a)
	}
	if _, err := Read(strings.NewReader("tls: {acme_ip: {ip: 9.9.9.9}}\nlisten: '0.0.0.0:443'\njournal: {enabled: false}")); err != nil {
		t.Fatal("proxy on 443 rejected:", err)
	}
	for _, bad := range []string{
		"tls: {acme_ip: {ip: 192.168.0.3}}\nlisten: '0.0.0.0:443'",
		"tls: {acme_ip: {}}\nlisten: '0.0.0.0:443'",
		"tls: {acme_ip: {ip: 9.9.9.9}}\nlisten: '0.0.0.0:8080'",
		"tls: {acme_ip: {ip: 9.9.9.9}}\nlisten: '0.0.0.0:8080'\nadmin: {listen: ':443'}\njournal: {enabled: false}",
		"tls: {acme_ip: {ip: 9.9.9.9, directory: 'http://ca'}}\nlisten: '0.0.0.0:443'",
		"tls: {acme_ip: {ip: 9.9.9.9, retry_min: 2h}}\nlisten: '0.0.0.0:443'",
		"tls: {cert_file: c.pem, key_file: k.pem, acme_ip: {ip: 9.9.9.9}}\nlisten: '0.0.0.0:443'",
	} {
		if _, err := Read(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestRuleSetSubscriptions(t *testing.T) {
	c, err := Read(strings.NewReader(`rulesets:
  - {id: core-secrets, type: remote, url: 'https://rules.example/core-secrets.yaml', token_env: RULES_TOKEN, update_interval: 6h, enabled: true}
  - {id: local, type: local, path: ./local.yaml, enabled: true}
`))
	if err != nil || len(c.RuleSets) != 2 || c.RuleSets[0].UpdateInterval != 6*time.Hour || c.RuleSets[0].TokenEnv != "RULES_TOKEN" {
		t.Fatal(c.RuleSets, err)
	}
	for _, bad := range []string{
		"rulesets: [{id: x, type: remote, url: 'file:///etc/passwd', enabled: true}]",
		"rulesets: [{id: x, type: local, path: a.yaml}, {id: x, type: local, path: b.yaml}]",
		"rulesets: [{id: x, type: local, path: a.yaml, unknown: 1}]",
	} {
		if _, err := Read(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestBootstrapGroupActions(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  map[string]string
	}{
		{"{}", nil},
		{"bootstrap: {group_actions: {'*': observe, contacts: enforce, core-secrets: disabled}}", map[string]string{"*": "observe", "contacts": "enforce", "core-secrets": "disabled"}},
	} {
		cfg, err := Read(strings.NewReader(tc.input))
		if err != nil {
			t.Fatalf("%s: err=%v", tc.input, err)
		}
		if len(cfg.Bootstrap.GroupActions) != len(tc.want) {
			t.Fatalf("%s: got %v, want %v", tc.input, cfg.Bootstrap.GroupActions, tc.want)
		}
		for k, v := range tc.want {
			if cfg.Bootstrap.GroupActions[k] != v {
				t.Fatalf("%s: key %q got %q, want %q", tc.input, k, cfg.Bootstrap.GroupActions[k], v)
			}
		}
	}
	for _, in := range []string{
		"bootstrap: {profile: corporate-pii}",
		"bootstrap: {group_actions: {'*': mask}}",
		"bootstrap: {group_actions: {contacts: allow}}",
		"bootstrap: {group_actions: {'': observe}}",
	} {
		if _, err := Read(strings.NewReader(in)); err == nil {
			t.Fatalf("accepted %q", in)
		}
	}
}

func TestBootstrapGroupMasks(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"{}", ""},
		{"bootstrap: {group_masks: {'*': alias, saas-gitleaks: redact}}", "alias"},
	} {
		cfg, err := Read(strings.NewReader(tc.input))
		if err != nil || cfg.Bootstrap.GroupMasks["*"] != tc.want {
			t.Fatalf("%s: masks=%v err=%v", tc.input, cfg.Bootstrap.GroupMasks, err)
		}
	}
	for _, in := range []string{"bootstrap: {group_masks: {'*': classic}}", "bootstrap: {mask_style: aliases}", "bootstrap: {alias_domain: aliases.example.am}"} {
		if _, err := Read(strings.NewReader(in)); err == nil {
			t.Fatalf("accepted %q", in)
		}
	}
}

func TestStateConfig(t *testing.T) {
	c, err := Read(strings.NewReader("{}"))
	if err != nil || c.State.Store != StoreMemory || c.State.Tenant != DefaultTenant || c.State.Path != "" {
		t.Fatal(c.State, err)
	}
	c, err = Read(strings.NewReader("state: {store: sqlite, path: /var/lib/llm-guard/history.sqlite, tenant: team}"))
	if err != nil || c.State.Store != StoreSQLite || c.State.Tenant != "team" || c.State.TTL != 24*time.Hour {
		t.Fatal(c.State, err)
	}
	for _, bad := range []string{"state: {store: sqlite}", "state: {store: redis}", "state: {path: h.sqlite}", "state: {tenant: ''}"} {
		if _, err := Read(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestBootstrapTelemetry(t *testing.T) {
	c, err := Read(strings.NewReader("{}"))
	if err != nil || c.Bootstrap.Telemetry != TelemetryMask || c.Bootstrap.Security().Telemetry != TelemetryMask {
		t.Fatalf("default telemetry = %q (sec=%+v), err=%v", c.Bootstrap.Telemetry, c.Bootstrap.Security(), err)
	}
	for _, valid := range []string{TelemetryMask, TelemetryDrop, TelemetryBlock} {
		cfg, err := Read(strings.NewReader("bootstrap: {telemetry: " + valid + "}"))
		if err != nil || cfg.Bootstrap.Telemetry != valid || cfg.Bootstrap.Security().Telemetry != valid {
			t.Fatalf("telemetry=%s: got %q err=%v", valid, cfg.Bootstrap.Telemetry, err)
		}
	}
	for _, bad := range []string{"bootstrap: {telemetry: ''}", "bootstrap: {telemetry: sinkhole}", "bootstrap: {telemetry: pass}"} {
		if _, err := Read(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted invalid %s", bad)
		}
	}
}
