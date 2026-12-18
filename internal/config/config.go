// Package config reads and validates the proxy's YAML configuration file:
// listeners, TLS and public mode, egress, body and work limits, the journal,
// the console listener, alerts, the replacement history store and the
// bootstrap settings and rule-set subscriptions that seed policy.db. It
// also decodes the key material passed through the environment.
package config

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/andreeyka/llm-guard/console/alerts"
	"github.com/andreeyka/llm-guard/console/policystore"
	"github.com/andreeyka/llm-guard/console/ruleset"
	"gopkg.in/yaml.v3"
	"io"
	"math"
	"net"
	"net/netip"
	"path"
	"strings"
	"time"
)

type CacheConfig struct {
	MaxBytes   int           `yaml:"max_bytes"`
	MaxEntries int           `yaml:"max_entries"`
	TTL        time.Duration `yaml:"ttl"`
}

// TLSConfig switches both listeners to TLS. Its presence turns on public mode:
// keys are required, listeners may leave loopback and egress is restricted.
// It takes either a certificate on disk (cert_file, key_file) or acme_ip.
type TLSConfig struct {
	CertFile string        `yaml:"cert_file"`
	KeyFile  string        `yaml:"key_file"`
	ACMEIP   *ACMEIPConfig `yaml:"acme_ip"`
}

// EgressConfig limits the destinations a public proxy may connect to.
type EgressConfig struct {
	Ports      []int    `yaml:"ports"`
	AllowCIDRs []string `yaml:"allow_cidrs"`
}

// Bootstrap seeds an empty policy.db on the first start. Afterwards the
// console owns these settings (policy.db) and the file no longer changes
// them: edit them in the console or with policy import.
type Bootstrap struct {
	// GroupActions seeds the action overrides of groups, rule-sets or "*":
	// enforce | observe | disabled. {"*": observe} caps every rule downward to observe.
	GroupActions map[string]string `yaml:"group_actions"`
	// GroupMasks seeds the mask mode of groups, rule-sets or "*":
	// token | alias | redact. {"*": alias} masks every rule that has an
	// alias source with fictional values of the same kind.
	GroupMasks map[string]string `yaml:"group_masks"`
	// OnUnsupported is block (default) or pass: whether a request that
	// cannot be masked is refused or forwarded unmasked.
	OnUnsupported string `yaml:"on_unsupported"`
	// ProviderCredentials is allow (default) or block: whether a request may
	// hand the provider a credential of its own to use, such as the token of
	// an MCP server. Either way the credential never reaches the journal.
	ProviderCredentials string `yaml:"provider_credentials"`
	// FileOperations is block (default) or allow: whether an upload or a
	// batch (support: files in the endpoint registry) may pass unmasked.
	FileOperations string `yaml:"file_operations"`
	// Telemetry is mask (default), drop (quiet sinkhole returning 200 OK) or
	// block (HTTP 422 / gRPC error) for endpoints marked telemetry: true.
	Telemetry     string `yaml:"telemetry"`
	ObserveStrict bool   `yaml:"observe_strict"`
	AuditRequired bool   `yaml:"audit_required"`
}

// Security is the seeded security policy.
func (b Bootstrap) Security() policystore.SecurityPolicy {
	return policystore.SecurityPolicy{ProviderCredentials: b.ProviderCredentials, OnUnsupported: b.OnUnsupported, FileOperations: b.FileOperations,
		Telemetry: b.Telemetry, ObserveStrict: b.ObserveStrict, AuditRequired: b.AuditRequired}
}

type Config struct {
	Alerts       alerts.Config `yaml:"alerts"`
	TLS          *TLSConfig    `yaml:"tls"`
	Egress       *EgressConfig `yaml:"egress"`
	Work         WorkConfig    `yaml:"work"`
	Cache        *CacheConfig  `yaml:"cache"`
	Journal      JournalConfig `yaml:"journal"`
	Admin        AdminConfig   `yaml:"admin"`
	Listen       string        `yaml:"listen"`
	MaxBodyBytes int64         `yaml:"max_body_bytes"`
	CADir        string        `yaml:"ca_dir"`
	// DataDir holds the control plane: policy.db (the runtime policy), the
	// verified rule-set cache (rulesets/) and the generated marker key when
	// LLM_GUARD_PROJECT_KEY is not set.
	DataDir       string      `yaml:"data_dir"`
	TrustedClient string      `yaml:"trusted_client"`
	State         StateConfig `yaml:"state"`
	Endpoints     struct {
		ExtraDir *string `yaml:"extra_dir"`
	} `yaml:"endpoints"`
	// RuleSets are the rule-set subscriptions an empty policy.db starts
	// with. Rules come only from rule-sets and console custom rules: without
	// an enabled rule-set the proxy refuses to start (fail-closed).
	RuleSets  []ruleset.Subscription `yaml:"rulesets"`
	Bootstrap Bootstrap              `yaml:"bootstrap"`
	Intercept struct {
		Bypass []string `yaml:"bypass"`
		Sniff  bool     `yaml:"sniff_body"`
	} `yaml:"intercept"`
}

// Values of file_operations.
const (
	FileOperationsBlock = "block"
	FileOperationsAllow = "allow"
)

// Values of bootstrap.telemetry.
const (
	TelemetryMask  = "mask"
	TelemetryDrop  = "drop"
	TelemetryBlock = "block"
)

func Read(r io.Reader) (Config, error) {
	c := Config{Work: defaultWork(), Listen: "127.0.0.1:8080", MaxBodyBytes: 32 << 20, CADir: ".llm-guard-ca", DataDir: ".llm-guard",
		Bootstrap: Bootstrap{OnUnsupported: UnsupportedBlock, ProviderCredentials: "allow", FileOperations: FileOperationsBlock, Telemetry: TelemetryMask}}
	c.Alerts = alerts.DefaultConfig()
	c.Journal = JournalConfig{Enabled: true, StoreBodies: true, Dir: ".llm-guard-journal", TTL: Retention(30 * 24 * time.Hour), StoreOriginals: true}
	c.Admin.Listen = "127.0.0.1:9081"
	c.State = StateConfig{TTL: 24 * time.Hour, Tenant: DefaultTenant, Store: StoreMemory}
	c.Intercept.Sniff = true
	source, err := io.ReadAll(r)
	if err != nil {
		return c, err
	}
	if err := checkRemovedWork(source); err != nil {
		return c, err
	}
	d := yaml.NewDecoder(bytes.NewReader(source))
	d.KnownFields(true)
	if err := d.Decode(&c); err != nil {
		return c, err
	}
	var extra any
	if !errors.Is(d.Decode(&extra), io.EOF) {
		return c, errors.New("expected one config document")
	}
	if err := ruleset.ValidateSubscriptions(c.RuleSets); err != nil {
		return c, err
	}
	if err := c.Alerts.Validate(); err != nil {
		return c, err
	}
	b := &c.Bootstrap
	if err := c.Work.validate(); err != nil {
		return c, err
	}
	if err := c.State.validate(); err != nil {
		return c, err
	}
	if v := c.Cache; v != nil && (v.MaxBytes <= 0 || v.MaxEntries <= 0 || v.TTL <= 0) {
		return c, errors.New("cache requires positive max_bytes, max_entries and ttl")
	}
	if c.Journal.Dir == "" || c.Journal.TTL <= 0 {
		return c, errors.New("invalid journal configuration")
	}
	if err := c.validateExposure(); err != nil {
		return c, err
	}
	if c.MaxBodyBytes <= 0 || c.MaxBodyBytes >= math.MaxInt32 || c.State.TTL <= 0 || (b.OnUnsupported != UnsupportedPass && b.OnUnsupported != UnsupportedBlock) || c.CADir == "" || c.DataDir == "" {
		return c, errors.New("invalid size, ttl, ca_dir, data_dir or on_unsupported policy")
	}
	for group, action := range b.GroupActions {
		if group == "" {
			return c, errors.New("bootstrap.group_actions requires non-empty group, rule-set or '*'")
		}
		if !policystore.ValidAction(action) {
			return c, fmt.Errorf("bootstrap.group_actions.%s must be enforce, observe or disabled", group)
		}
	}
	for group, mode := range b.GroupMasks {
		if !policystore.ValidMaskMode(mode) {
			return c, fmt.Errorf("bootstrap.group_masks.%s must be token, alias or redact", group)
		}
	}
	if b.ProviderCredentials != "allow" && b.ProviderCredentials != "block" {
		return c, errors.New("bootstrap.provider_credentials must be allow or block")
	}
	if b.FileOperations != FileOperationsAllow && b.FileOperations != FileOperationsBlock {
		return c, errors.New("bootstrap.file_operations must be allow or block")
	}
	if !policystore.ValidTelemetry(b.Telemetry) {
		return c, errors.New("bootstrap.telemetry must be mask, drop or block")
	}
	for _, p := range c.Intercept.Bypass {
		if _, err := path.Match(p, ""); err != nil {
			return c, err
		}
	}
	return c, nil
}

// Public reports whether the listeners serve TLS with key authentication.
func (c Config) Public() bool { return c.TLS != nil }

// validateExposure keeps local mode on loopback and checks the public settings.
func (c *Config) validateExposure() error {
	if !c.Public() {
		if !localAddress(c.Admin.Listen) {
			return errors.New("admin listen must use an explicit loopback address without tls")
		}
		if !localAddress(c.Listen) {
			return errors.New("listen must use an explicit loopback address without tls")
		}
		if c.Egress != nil {
			return errors.New("egress applies only with tls")
		}
		return nil
	}
	if c.TLS.ACMEIP != nil {
		if err := c.validateACMEIP(); err != nil {
			return err
		}
	} else if c.TLS.CertFile == "" || c.TLS.KeyFile == "" {
		return errors.New("tls requires cert_file and key_file, or acme_ip")
	}
	_, proxyPort, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return errors.New("invalid listen address")
	}
	_, adminPort, err := net.SplitHostPort(c.Admin.Listen)
	if err != nil {
		return errors.New("invalid admin listen address")
	}
	if c.Journal.Enabled && proxyPort == adminPort && proxyPort != "0" {
		return errors.New("admin and proxy listeners need different ports")
	}
	if c.Egress == nil {
		c.Egress = &EgressConfig{}
	}
	if len(c.Egress.Ports) == 0 {
		c.Egress.Ports = []int{443}
	}
	for _, port := range c.Egress.Ports {
		if port < 1 || port > 65535 {
			return errors.New("egress ports must be between 1 and 65535")
		}
	}
	for _, cidr := range c.Egress.AllowCIDRs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return errors.New("invalid egress allow_cidrs entry " + cidr)
		}
	}
	return nil
}

func (c Config) Bypassed(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, pattern := range c.Intercept.Bypass {
		if ok, _ := path.Match(strings.ToLower(pattern), host); ok {
			return true
		}
	}
	return false
}

// ProjectKey decodes the marker key, nil when it is not set: the proxy then
// uses a key generated once under data_dir, so the mode can switch to mask at
// runtime without a restart.
func ProjectKey(encoded string) ([]byte, error) {
	if encoded == "" {
		return nil, nil
	}
	return SecretKey("LLM_GUARD_PROJECT_KEY", encoded)
}

// SecretKey decodes a 32-byte key given in Base64 by the environment
// variable name.
func SecretKey(name, encoded string) ([]byte, error) {
	b, e := base64.StdEncoding.Strict().DecodeString(encoded)
	if e != nil || len(b) != 32 {
		return nil, errors.New(name + " requires 32 base64-encoded bytes")
	}
	return b, nil
}

// Interval is a duration written as "2s", or 0 / "off" to turn something off.
type Interval time.Duration

func (d *Interval) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode && (n.Value == "off" || n.Value == "0" && n.ShortTag() == "!!int") {
		*d = 0
		return nil
	}
	v, err := time.ParseDuration(n.Value)
	if err != nil || n.Kind != yaml.ScalarNode {
		return fmt.Errorf("invalid interval %q", n.Value)
	}
	*d = Interval(v)
	return nil
}
