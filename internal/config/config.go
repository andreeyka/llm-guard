package config

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/andreeyka/llm-guard/console/alerts"
	"github.com/andreeyka/llm-guard/console/rulebundle"
	"gopkg.in/yaml.v3"
	"io"
	"math"
	"net"
	"net/netip"
	"path"
	"regexp"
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

type Config struct {
	Alerts       alerts.Config `yaml:"alerts"`
	TLS          *TLSConfig    `yaml:"tls"`
	Egress       *EgressConfig `yaml:"egress"`
	Work         WorkConfig    `yaml:"work"`
	Cache        *CacheConfig  `yaml:"cache"`
	Journal      JournalConfig `yaml:"journal"`
	Admin        AdminConfig   `yaml:"admin"`
	Listen       string        `yaml:"listen"`
	Mode         string        `yaml:"mode"`
	MaskStyle    string        `yaml:"mask_style"`
	MaskDomain   string        `yaml:"mask_domain"`
	MaxBodyBytes int64         `yaml:"max_body_bytes"`
	Unsupported  string        `yaml:"on_unsupported"`
	// ProviderCredentials is allow (default) or block: whether a request may
	// hand the provider a credential of its own to use, such as the token of
	// an MCP server. Either way the credential never reaches the journal.
	ProviderCredentials string `yaml:"provider_credentials"`
	// FileOperations is block (default) or allow: whether an upload or a
	// batch (support: files in the endpoint registry) may pass unmasked.
	FileOperations string      `yaml:"file_operations"`
	CADir          string      `yaml:"ca_dir"`
	TrustedClient  string      `yaml:"trusted_client"`
	State          StateConfig `yaml:"state"`
	Endpoints      struct {
		ExtraDir *string `yaml:"extra_dir"`
	} `yaml:"endpoints"`
	Rules struct {
		Packs    []rulebundle.Pack  `yaml:"packs"`
		Remote   *rulebundle.Remote `yaml:"remote"`
		ExtraDir *string            `yaml:"extra_dir"`
		// Console is "read" (switches shown locked) or "write" (switches work).
		Console string `yaml:"console"`
		// Promote allows the write console to move changes into project files.
		Promote bool `yaml:"promote"`
		// Watch is how often the rule and endpoint files are checked for
		// changes, which are then loaded without SIGHUP. 0 turns it off.
		Watch Interval `yaml:"watch"`
	} `yaml:"rules"`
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

// Values of mask_style. Classic replaces text with markers, enhanced with
// fictional values of the same kind where a generator exists.
const (
	MaskStyleClassic  = "classic"
	MaskStyleEnhanced = "enhanced"
)

var maskDomainPattern = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

func Read(r io.Reader) (Config, error) {
	c := Config{Work: defaultWork(), Listen: "127.0.0.1:8080", Mode: "mask", MaskStyle: MaskStyleClassic, MaskDomain: "example.invalid", MaxBodyBytes: 32 << 20, Unsupported: UnsupportedBlock, ProviderCredentials: "allow", FileOperations: FileOperationsBlock, CADir: ".llm-guard-ca"}
	c.Alerts = alerts.DefaultConfig()
	c.Journal = JournalConfig{Enabled: true, StoreBodies: true, Dir: ".llm-guard-journal", TTL: Retention(30 * 24 * time.Hour), StoreOriginals: true}
	c.Admin.Listen = "127.0.0.1:9081"
	c.State = StateConfig{TTL: 24 * time.Hour, Tenant: DefaultTenant, Store: StoreMemory}
	c.Intercept.Sniff = true
	c.Rules.Console = RulesConsoleRead
	c.Rules.Promote = true
	c.Rules.Watch = Interval(2 * time.Second)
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
	if err := c.validateRuleSources(); err != nil {
		return c, err
	}
	if err := c.Alerts.Validate(); err != nil {
		return c, err
	}
	if c.MaskStyle != MaskStyleClassic && c.MaskStyle != MaskStyleEnhanced {
		return c, errors.New("mask_style must be classic or enhanced")
	}
	if c.MaskStyle == MaskStyleEnhanced && c.Mode != "mask" {
		return c, errors.New("enhanced mask_style requires mode: mask")
	}
	c.MaskDomain = strings.ToLower(c.MaskDomain)
	if len(c.MaskDomain) > 200 || !maskDomainPattern.MatchString(c.MaskDomain) {
		return c, errors.New("mask_domain must be a DNS suffix such as aliases.example.am")
	}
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
	if c.Mode != "mask" && c.Mode != "redact" && c.Mode != "observe" || c.MaxBodyBytes <= 0 || c.MaxBodyBytes >= math.MaxInt32 || c.State.TTL <= 0 || (c.Unsupported != UnsupportedPass && c.Unsupported != UnsupportedBlock) || c.CADir == "" {
		return c, errors.New("invalid mode, size, ttl, ca_dir or unsupported policy")
	}
	if c.ProviderCredentials != "allow" && c.ProviderCredentials != "block" {
		return c, errors.New("provider_credentials must be allow or block")
	}
	if c.FileOperations != FileOperationsAllow && c.FileOperations != FileOperationsBlock {
		return c, errors.New("file_operations must be allow or block")
	}
	if c.Rules.Console != RulesConsoleRead && c.Rules.Console != RulesConsoleWrite {
		return c, errors.New("rules.console must be read or write")
	}
	c.Rules.Promote = c.Rules.Promote && c.Rules.Console == RulesConsoleWrite
	if w := time.Duration(c.Rules.Watch); w < 0 || w > 0 && w < 100*time.Millisecond {
		return c, errors.New("rules.watch must be 0 (off) or at least 100ms")
	}
	for _, p := range c.Intercept.Bypass {
		if _, err := path.Match(p, ""); err != nil {
			return c, err
		}
	}
	return c, nil
}

// Console modes for switching rules from the journal viewer.
const (
	RulesConsoleRead  = "read"
	RulesConsoleWrite = "write"
)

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

// ProjectKey decodes the marker key. Mask mode requires it; other modes
// mint no markers and accept its absence (nil).
func ProjectKey(mode, encoded string) ([]byte, error) {
	if encoded == "" && mode != "mask" {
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
