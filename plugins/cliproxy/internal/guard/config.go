package guard

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/andreeyka/llm-guard/console/rulebundle"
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
	Fallback *bool         `yaml:"fallback"`
	Rules    RulesConfig   `yaml:"rules"`
	Style    StyleConfig   `yaml:"style"`
	Failure  FailureConfig `yaml:"failure"`
	// ProviderCredentials is allow (default) or block: whether a request may
	// hand the provider a credential of its own to use, such as the token
	// of an MCP server. Either way it never reaches the journal.
	ProviderCredentials engine.CredentialPolicy `yaml:"provider_credentials"`
	Cache               CacheConfig             `yaml:"cache"`
	History             HistoryConfig           `yaml:"history"`
	Journal             JournalConfig           `yaml:"journal"`
	Limits              Limits                  `yaml:"limits"`
	Portal              PortalConfig            `yaml:"portal"`

	// Unknown lists keys the plugin does not know (status warning).
	Unknown []string `yaml:"-"`
}

// FailureConfig maps to engine.FailurePolicy.
type FailureConfig struct {
	// ObserveStrict rejects a request whose observe-only rules fail. By
	// default observe work is best-effort: the failure is recorded in
	// Coverage and never undoes completed masking.
	ObserveStrict bool `yaml:"observe_strict"`
	AuditRequired bool `yaml:"audit_required"`
	// RemovedObserveBestEffort catches the pre-S9-review key, whose meaning
	// and default are inverted by observe_strict: it is refused, not ignored.
	RemovedObserveBestEffort *bool `yaml:"observe_best_effort"`
}

// CacheConfig maps to engine.CacheOptions; zero disables the cache.
type CacheConfig struct {
	MaxBytes   uint64        `yaml:"max_bytes"`
	MaxEntries uint64        `yaml:"max_entries"`
	TTL        time.Duration `yaml:"ttl"`
}

// HistoryConfig selects the continuity store. Store "memory" (default) is
// the engine MemoryStore, "off" disables continuity, any other name must be
// registered with RegisterStateStore (the durable S10 store).
//
// Backend is the history namespace. CPA selects the upstream credential
// inside the nested execution and never attests it to request hooks, so the
// plugin cannot bind a per-credential Backend itself (engine contract,
// "Backend"). Without Backend nothing is published and requests that
// continue a stored response are refused. Setting Backend is the
// operator's attestation that all upstream credentials of this CPA share
// one response-ID namespace.
type HistoryConfig struct {
	MaxBytes    int64 `yaml:"max_bytes"`
	maxBytesSet bool
	Store       string        `yaml:"store"`
	TTL         time.Duration `yaml:"ttl"`
	Backend     string        `yaml:"backend"`
	// Durable store settings (history.store: sqlite). Path is absolute or
	// relative to data_dir. Epoch names the current storage key epoch; keys
	// live in data_dir/keys, never in YAML.
	Path               string `yaml:"path"`
	Epoch              string `yaml:"epoch"`
	Readers            int    `yaml:"readers"`
	MaxPairs           int    `yaml:"max_pairs"`
	MaxSnapshotBytes   int    `yaml:"max_snapshot_bytes"`
	MaxEntriesPerChain int    `yaml:"max_entries_per_chain"`
	MaxEntriesPerScope int    `yaml:"max_entries_per_scope"`
}

// UnmarshalYAML distinguishes an omitted budget from an explicitly invalid zero.
func (c *HistoryConfig) UnmarshalYAML(node *yaml.Node) error {
	type plain HistoryConfig
	decoded := plain{MaxBytes: engine.DefaultMemoryStoreMaxBytes}
	if err := node.Decode(&decoded); err != nil {
		return err
	}
	*c = HistoryConfig(decoded)
	c.maxBytesSet = true
	return nil
}

// JournalConfig maps to engine.CapturePolicy and the event fan-out.
type JournalConfig struct {
	KeyDir   string `yaml:"key_dir"`
	KeyEpoch string `yaml:"key_epoch"`
	// Store selects the durable journal: "off" (default) or a registered
	// journal ("console": the S8 console journal in Dir, kept TTL).
	Store                string        `yaml:"store"`
	Dir                  string        `yaml:"dir"`
	TTL                  time.Duration `yaml:"ttl"`
	Capture              string        `yaml:"capture"` // metadata (default), redacted, originals
	MaxBodyBytes         uint64        `yaml:"max_body_bytes"`
	maxBodyBytesSet      bool
	MaxFindings          uint64 `yaml:"max_findings"`
	maxFindingsSet       bool
	IncludeFindingValues bool `yaml:"include_finding_values"`
	findingValuesSet     bool
	Queue                int `yaml:"queue"` // bounded event queue per sink
	// Audit (failure.audit_required): durable synchronous writes, at most
	// AuditConcurrency at once, each within AuditTimeout; otherwise refused.
	AuditTimeout     time.Duration `yaml:"audit_timeout"`
	AuditConcurrency int           `yaml:"audit_concurrency"`
}

// UnmarshalYAML records which capture limits and value flags were set explicitly.
func (c *JournalConfig) UnmarshalYAML(node *yaml.Node) error {
	type plain JournalConfig
	var decoded plain
	if err := node.Decode(&decoded); err != nil {
		return err
	}
	*c = JournalConfig(decoded)
	if node.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(node.Content); i += 2 {
			switch node.Content[i].Value {
			case "max_body_bytes":
				c.maxBodyBytesSet = true
			case "max_findings":
				c.maxFindingsSet = true
			case "include_finding_values":
				c.findingValuesSet = true
			}
		}
	}
	return nil
}

// HasOriginals reports whether the journal retains encrypted originals
// (bodies in originals mode, or finding values and paths in metadata mode).
func (c JournalConfig) HasOriginals() bool {
	return c.Capture == "originals" || (c.Capture == "metadata" && c.IncludeFindingValues)
}

// HasBodies reports whether the journal stores request and response bodies.
func (c JournalConfig) HasBodies() bool {
	return c.Capture != "metadata" && c.Capture != "" && c.MaxBodyBytes > 0
}

// RulesConfig lists ordered YAML overlays over the built-in catalog; later
// layers override earlier ones. Builtin=false compiles the layers alone.
type RulesConfig struct {
	Builtin *bool         `yaml:"builtin"`
	Layers  []LayerConfig `yaml:"layers"`
	// Packs and Remote are rule pack sources of the rules manager (same
	// format as the proxy rules.packs / rules.remote).
	Packs  []rulebundle.Pack  `yaml:"packs"`
	Remote *rulebundle.Remote `yaml:"remote"`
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

// BudgetConfig overrides engine.DefaultBudget field by field: a zero field
// keeps the engine default (the single calibrated source, contract section "Бюджет").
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
	defaultID                 = "llm-guard"
	defaultTenant             = "cliproxy"
	defaultMaxExchanges       = 1024
	defaultMaskTimeout        = 30 * time.Second
	defaultRestoreTimeout     = 30 * time.Second
	defaultStreamIdleTimeout  = 5 * time.Minute
	defaultStreamTimeout      = 60 * time.Minute
	defaultDrainTimeout       = 30 * time.Second
	defaultExchangeTTL        = 2 * time.Hour
	defaultCleanupTimeout     = 5 * time.Second
	defaultHistoryTTL         = 24 * time.Hour // same as the proxy state.ttl
	defaultEventQueue         = 1024
	defaultJournalBodyLimit   = 128 << 10 // same as console/journal.BodyLimit
	defaultJournalMaxFindings = 512       // same as console/journal.HitLimit
	historyMemory             = "memory"
	historyOff                = "off"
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
	c.Unknown = unknownKeys(raw)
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
	if c.Rules.Builtin == nil {
		on := true
		c.Rules.Builtin = &on
	}
	setDefault(&c.History.Store, historyMemory)
	setDefault(&c.History.TTL, defaultHistoryTTL)
	if !c.History.maxBytesSet {
		setDefault(&c.History.MaxBytes, engine.DefaultMemoryStoreMaxBytes)
	}
	setDefault(&c.Journal.Capture, "metadata")
	setDefault(&c.Journal.Store, journalOff)
	setDefault(&c.Journal.Dir, "journal")
	setDefault(&c.Journal.TTL, defaultJournalTT)
	setDefault(&c.Journal.AuditTimeout, 5*time.Second)
	setDefault(&c.Journal.AuditConcurrency, 4)
	setDefault(&c.Journal.Queue, defaultEventQueue)
	if c.Journal.Store != journalOff {
		if !c.Journal.maxFindingsSet && c.Journal.MaxFindings == 0 {
			c.Journal.MaxFindings = defaultJournalMaxFindings
		}
		if c.Journal.Capture != "metadata" && !c.Journal.maxBodyBytesSet && c.Journal.MaxBodyBytes == 0 {
			c.Journal.MaxBodyBytes = defaultJournalBodyLimit
		}
		if !c.Journal.findingValuesSet && c.Journal.Capture != "redacted" {
			c.Journal.IncludeFindingValues = true
		}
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
	if c.Failure.AuditRequired && c.Journal.Store == journalOff {
		errs = append(errs, errors.New("config: failure.audit_required needs a durable journal (journal.store: console)"))
	}
	if c.Journal.AuditConcurrency < 0 || c.Journal.AuditTimeout < 0 {
		errs = append(errs, errors.New("config: journal.audit_timeout and journal.audit_concurrency must be positive"))
	}
	if c.Failure.RemovedObserveBestEffort != nil {
		errs = append(errs, errors.New("config: failure.observe_best_effort was removed; use failure.observe_strict (default false = best-effort)"))
	}
	if _, ok := captureModes[c.Journal.Capture]; !ok {
		errs = append(errs, fmt.Errorf("config: journal.capture %q is not metadata, redacted or originals", c.Journal.Capture))
	}
	if c.History.Store == historyMemory && c.History.MaxBytes <= 0 {
		errs = append(errs, errors.New("config: history.max_bytes must be positive for memory storage"))
	}
	if c.History.TTL < 0 || c.Journal.TTL < 0 || c.Journal.Queue < 0 {
		errs = append(errs, errors.New("config: history.ttl, journal.ttl and journal.queue must be positive"))
	}
	if h := c.History; h.Readers < 0 || h.MaxPairs < 0 || h.MaxSnapshotBytes < 0 || h.MaxEntriesPerChain < 0 || h.MaxEntriesPerScope < 0 {
		errs = append(errs, errors.New("config: history store limits must be non-negative"))
	}
	if cc := c.Cache; (cc.MaxBytes != 0 || cc.MaxEntries != 0 || cc.TTL != 0) && (cc.MaxBytes == 0 || cc.MaxEntries == 0 || cc.TTL <= 0) {
		errs = append(errs, errors.New("config: cache requires positive max_bytes, max_entries and ttl"))
	}
	for i, l := range c.Rules.Layers {
		if l.Path != "" && (!filepath.IsLocal(l.Path) || filepath.Clean(l.Path) == ".") {
			errs = append(errs, fmt.Errorf("config: rules.layers[%d].path must be relative to data_dir", i))
		}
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
	var root *os.Root
	defer func() {
		if root != nil {
			_ = root.Close()
		}
	}()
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
		if root == nil {
			var err error
			root, err = os.OpenRoot(c.DataDir)
			if err != nil {
				return nil, fmt.Errorf("rules.layers: %w", err)
			}
		}
		body, err := root.ReadFile(filepath.Clean(l.Path))
		if err != nil {
			return nil, fmt.Errorf("rules.layers[%d]: read %s: %w", i, l.Path, err)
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

var captureModes = map[string]engine.CaptureMode{
	"metadata":  engine.CaptureMetadata,
	"redacted":  engine.CaptureRedacted,
	"originals": engine.CaptureOriginals,
}

// budget starts from engine.DefaultBudget and overrides the configured
// fields. Plugin wall-clock deadlines double as engine cooperative deadlines.
func (c Config) budget() engine.BudgetPolicy {
	b := c.Limits.Budget
	out := engine.DefaultBudget()
	scale := func(dst *engine.ScalingLimit, s ScalingConfig) {
		override(&dst.Base, s.Base)
		override(&dst.PerKiB, s.PerKiB)
		override(&dst.HardCap, s.HardCap)
	}
	scale(&out.Candidates, b.Candidates)
	scale(&out.ScanBytes, b.ScanBytes)
	for dst, v := range map[*uint64]uint64{
		&out.InputMarkers: b.InputMarkers, &out.ItemHashBytes: b.ItemHashBytes, &out.FieldHashBytes: b.FieldHashBytes,
		&out.NewTextBytes: b.NewTextBytes, &out.Occurrences: b.Occurrences, &out.OutputBytes: b.OutputBytes,
		&out.MaxBodyBytes: b.MaxBodyBytes, &out.MaxPendingStreamBytes: b.MaxPendingStreamBytes, &out.MaxPendingFrames: b.MaxPendingFrames,
	} {
		override(dst, v)
	}
	out.MaskTimeout = c.Limits.MaskTimeout
	out.StreamIdleTimeout = c.Limits.StreamIdleTimeout
	return out
}

func override(dst *uint64, v uint64) {
	if v != 0 {
		*dst = v
	}
}

func (c Config) maskStyle() string {
	if c.Mode != engine.MaskMode {
		return ""
	}
	if c.Style.Aliases {
		return "enhanced"
	}
	return "classic"
}

func (c Config) capture() engine.CapturePolicy {
	switch c.Journal.Capture {
	case "originals":
		return engine.CapturePolicy{
			Mode:                 engine.CaptureOriginals,
			MaxBodyBytes:         c.Journal.MaxBodyBytes,
			MaxFindings:          c.Journal.MaxFindings,
			IncludeFindingValues: c.Journal.IncludeFindingValues,
		}
	case "redacted":
		return engine.CapturePolicy{
			Mode:         engine.CaptureRedacted,
			MaxBodyBytes: c.Journal.MaxBodyBytes,
			MaxFindings:  c.Journal.MaxFindings,
		}
	default:
		if c.Journal.IncludeFindingValues {
			return engine.CapturePolicy{
				Mode:                 engine.CaptureOriginals,
				MaxFindings:          c.Journal.MaxFindings,
				IncludeFindingValues: true,
			}
		}
		return engine.CapturePolicy{
			Mode:        engine.CaptureMetadata,
			MaxFindings: c.Journal.MaxFindings,
		}
	}
}

// builtins returns the catalog source: nil means the engine's embedded
// catalog; an empty filesystem disables it.
func (c Config) builtins() fs.FS {
	if c.Rules.Builtin != nil && !*c.Rules.Builtin {
		return noCatalog{}
	}
	return nil
}

// noCatalog is an empty catalog source (fs.Glob finds no files in it).
type noCatalog struct{}

func (noCatalog) Open(string) (fs.File, error) { return nil, fs.ErrNotExist }
