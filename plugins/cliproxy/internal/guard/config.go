package guard

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/andreeyka/llm-guard/engine"
	"gopkg.in/yaml.v3"
)

// StrictMode selects how host route attestation (CPA patch (b)) is used.
type StrictMode string

const (
	// StrictAuto masks in the executor whenever the host attests the route and
	// falls back to the conservative scheme on hosts without attestation.
	StrictAuto StrictMode = "auto"
	// StrictOff always uses the conservative scheme, even on attested hosts.
	StrictOff StrictMode = "off"
	// StrictRequired refuses unattested requests and omits the request body
	// from intercept_before. Use only with a patched CPA.
	StrictRequired StrictMode = "required"
)

// Config is the plugin section of the CPA config (plugins.configs.<id>).
// Host-owned keys (enabled, priority, required) are ignored here.
type Config struct {
	// ID is the host-local plugin id; executor routes and attestation compare it.
	ID string `yaml:"id"`
	// Tenant is the trusted history tenant of this CPA instance.
	Tenant string `yaml:"tenant"`
	// Mode is the engine processing mode: mask, redact or observe.
	Mode engine.Mode `yaml:"mode"`
	// DataDir holds plugin state (marker key, relative rule layers). Absolute only.
	DataDir string `yaml:"data_dir"`
	// Strict selects the use of host route attestation.
	Strict StrictMode `yaml:"strict"`
	// Fallback allows interceptor fallback restoration on the conservative path
	// when the request did not reach the plugin executor (06 §2.2 pilot fallback).
	Fallback *bool       `yaml:"fallback"`
	Rules    RulesConfig `yaml:"rules"`
	Style    StyleConfig `yaml:"style"`
	Limits   Limits      `yaml:"limits"`
}

// RulesConfig lists ordered YAML overlays; later layers override earlier ones.
type RulesConfig struct {
	Layers []LayerConfig `yaml:"layers"`
}

// LayerConfig is one overlay given either inline or as a file. Relative paths
// resolve under data_dir and must stay inside it.
type LayerConfig struct {
	Name string `yaml:"name"`
	Path string `yaml:"path"`
	YAML string `yaml:"yaml"`
}

// StyleConfig maps to engine.Style.
type StyleConfig struct {
	Aliases     bool   `yaml:"aliases"`
	AliasDomain string `yaml:"alias_domain"`
}

// Limits are plugin wall-clock deadlines, admission limits and the engine budget.
type Limits struct {
	MaxExchanges      int           `yaml:"max_exchanges"`
	MaskTimeout       time.Duration `yaml:"mask_timeout"`
	RestoreTimeout    time.Duration `yaml:"restore_timeout"`
	StreamIdleTimeout time.Duration `yaml:"stream_idle_timeout"`
	StreamTimeout     time.Duration `yaml:"stream_timeout"`
	DrainTimeout      time.Duration `yaml:"drain_timeout"`
	ExchangeTTL       time.Duration `yaml:"exchange_ttl"`
	CleanupTimeout    time.Duration `yaml:"cleanup_timeout"`
	Budget            BudgetConfig  `yaml:"budget"`
}

// ScalingConfig maps to engine.ScalingLimit.
type ScalingConfig struct {
	Base    uint64 `yaml:"base"`
	PerKiB  uint64 `yaml:"per_kib"`
	HardCap uint64 `yaml:"hard_cap"`
}

// BudgetConfig maps to engine.BudgetPolicy. The plugin defines no defaults:
// unset fields stay zero and engine Compile rejects them, so a missing budget
// fails closed instead of running unbounded (see the S7 report).
type BudgetConfig struct {
	Candidates            ScalingConfig `yaml:"candidates"`
	ScanBytes             ScalingConfig `yaml:"scan_bytes"`
	InputMarkers          uint64        `yaml:"input_markers"`
	ItemHashBytes         uint64        `yaml:"item_hash_bytes"`
	FieldHashBytes        uint64        `yaml:"field_hash_bytes"`
	NewTextBytes          uint64        `yaml:"new_text_bytes"`
	Occurrences           uint64        `yaml:"occurrences"`
	OutputBytes           uint64        `yaml:"output_bytes"`
	MaxBodyBytes          uint64        `yaml:"max_body_bytes"`
	MaxPendingStreamBytes uint64        `yaml:"max_pending_stream_bytes"`
	MaxPendingFrames      uint64        `yaml:"max_pending_frames"`
}

// Plugin-owned defaults. They bound plugin resources and wall time only; what
// is sensitive is decided by the rule layers.
const (
	defaultID                = "llm-guard"
	defaultTenant            = "cliproxy"
	defaultMaxExchanges      = 1024
	defaultMaskTimeout       = 30 * time.Second
	defaultRestoreTimeout    = 30 * time.Second
	defaultStreamIdleTimeout = 5 * time.Minute
	defaultStreamTimeout     = 60 * time.Minute
	defaultDrainTimeout      = 30 * time.Second
	defaultExchangeTTL       = 2 * time.Hour
	defaultCleanupTimeout    = 5 * time.Second
)

// ParseConfig decodes and validates the plugin YAML. Unknown keys are allowed
// because CPA passes host-owned keys in the same section.
func ParseConfig(raw []byte) (Config, error) {
	var c Config
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := yaml.Unmarshal(raw, &c); err != nil {
			return Config{}, fmt.Errorf("config: %w", err)
		}
	}
	c.applyDefaults()
	return c, c.validate()
}

func (c *Config) applyDefaults() {
	if c.ID == "" {
		c.ID = defaultID
	}
	if c.Tenant == "" {
		c.Tenant = defaultTenant
	}
	if c.Mode == "" {
		c.Mode = engine.MaskMode
	}
	if c.Strict == "" {
		c.Strict = StrictAuto
	}
	if c.Fallback == nil {
		on := true
		c.Fallback = &on
	}
	l := &c.Limits
	setDefault(&l.MaxExchanges, defaultMaxExchanges)
	setDefault(&l.MaskTimeout, defaultMaskTimeout)
	setDefault(&l.RestoreTimeout, defaultRestoreTimeout)
	setDefault(&l.StreamIdleTimeout, defaultStreamIdleTimeout)
	setDefault(&l.StreamTimeout, defaultStreamTimeout)
	setDefault(&l.DrainTimeout, defaultDrainTimeout)
	setDefault(&l.ExchangeTTL, defaultExchangeTTL)
	setDefault(&l.CleanupTimeout, defaultCleanupTimeout)
}

func setDefault[T comparable](v *T, def T) {
	var zero T
	if *v == zero {
		*v = def
	}
}

func (c Config) validate() error {
	var errs []error
	switch c.Mode {
	case engine.MaskMode, engine.RedactMode, engine.ObserveMode:
	default:
		errs = append(errs, fmt.Errorf("config: mode %q is not mask, redact or observe", c.Mode))
	}
	switch c.Strict {
	case StrictAuto, StrictOff, StrictRequired:
	default:
		errs = append(errs, fmt.Errorf("config: strict %q is not auto, off or required", c.Strict))
	}
	if c.DataDir == "" {
		errs = append(errs, errors.New("config: data_dir is required"))
	} else if !filepath.IsAbs(c.DataDir) || filepath.Clean(c.DataDir) != c.DataDir {
		errs = append(errs, fmt.Errorf("config: data_dir %q must be a clean absolute path", c.DataDir))
	}
	for i, l := range c.Rules.Layers {
		if (l.Path == "") == (l.YAML == "") {
			errs = append(errs, fmt.Errorf("config: rules.layers[%d] needs exactly one of path or yaml", i))
		}
	}
	l := c.Limits
	if l.MaxExchanges < 0 {
		errs = append(errs, errors.New("config: limits.max_exchanges must be positive"))
	}
	for name, d := range map[string]time.Duration{
		"mask_timeout": l.MaskTimeout, "restore_timeout": l.RestoreTimeout,
		"stream_idle_timeout": l.StreamIdleTimeout, "stream_timeout": l.StreamTimeout,
		"drain_timeout": l.DrainTimeout, "exchange_ttl": l.ExchangeTTL, "cleanup_timeout": l.CleanupTimeout,
	} {
		if d < 0 {
			errs = append(errs, fmt.Errorf("config: limits.%s must be positive", name))
		}
	}
	return errors.Join(errs...)
}

// FallbackEnabled reports whether interceptor fallback restoration may run.
// Strict-required deployments never use it.
func (c Config) FallbackEnabled() bool {
	return c.Fallback != nil && *c.Fallback && c.Strict != StrictRequired
}

// loadLayers resolves rule layers into engine layers.
func (c Config) loadLayers() ([]engine.Layer, error) {
	out := make([]engine.Layer, 0, len(c.Rules.Layers))
	for i, l := range c.Rules.Layers {
		name := l.Name
		if name == "" {
			name = fmt.Sprintf("layer-%d", i)
		}
		if l.YAML != "" {
			out = append(out, engine.Layer{Name: name, YAML: []byte(l.YAML)})
			continue
		}
		path, err := c.resolve(l.Path)
		if err != nil {
			return nil, fmt.Errorf("rules.layers[%d]: %w", i, err)
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("rules.layers[%d]: read %s: %w", i, path, err)
		}
		out = append(out, engine.Layer{Name: name, YAML: body})
	}
	return out, nil
}

// resolve maps a configured path: absolute paths are used as is, relative
// paths must stay under data_dir.
func (c Config) resolve(p string) (string, error) {
	if filepath.IsAbs(p) {
		return filepath.Clean(p), nil
	}
	full := filepath.Join(c.DataDir, p)
	rel, err := filepath.Rel(c.DataDir, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q escapes data_dir", p)
	}
	return full, nil
}

// budget converts the configured budget into the engine policy. Plugin
// wall-clock deadlines double as engine cooperative deadlines.
func (c Config) budget() engine.BudgetPolicy {
	b := c.Limits.Budget
	scale := func(s ScalingConfig) engine.ScalingLimit {
		return engine.ScalingLimit{Base: s.Base, PerKiB: s.PerKiB, HardCap: s.HardCap}
	}
	return engine.BudgetPolicy{
		Candidates:            scale(b.Candidates),
		ScanBytes:             scale(b.ScanBytes),
		InputMarkers:          b.InputMarkers,
		ItemHashBytes:         b.ItemHashBytes,
		FieldHashBytes:        b.FieldHashBytes,
		NewTextBytes:          b.NewTextBytes,
		Occurrences:           b.Occurrences,
		OutputBytes:           b.OutputBytes,
		MaxBodyBytes:          b.MaxBodyBytes,
		MaxPendingStreamBytes: b.MaxPendingStreamBytes,
		MaxPendingFrames:      b.MaxPendingFrames,
		MaskTimeout:           c.Limits.MaskTimeout,
		StreamIdleTimeout:     c.Limits.StreamIdleTimeout,
	}
}
