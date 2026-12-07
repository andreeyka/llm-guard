package guard

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/andreeyka/llm-guard/console/policystore"
	"github.com/andreeyka/llm-guard/console/ruleset"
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
	// DataDir holds plugin state: the marker key, the control plane
	// (policy.db and the verified rule-set cache rulesets/). Absolute only.
	DataDir string `yaml:"data_dir"`
	// RuleSets are the rule-set subscriptions an empty policy.db starts with.
	// Rules come only from rule-sets and console custom rules: without an
	// enabled rule-set that verifies the plugin refuses all traffic.
	RuleSets []ruleset.Subscription `yaml:"rulesets"`
	// Bootstrap seeds an empty policy.db. Afterwards rule actions, mask
	// modes and the security switches are console settings (policy.db):
	// reconfiguration never overwrites them.
	Bootstrap BootstrapConfig `yaml:"bootstrap"`
	// Strict selects the use of host route attestation.
	Strict StrictMode `yaml:"strict"`
	// Fallback allows interceptor fallback restoration on the conservative path
	// when the request did not reach the plugin executor (06 §2.2 pilot fallback).
	Fallback *bool         `yaml:"fallback"`
	Cache    CacheConfig   `yaml:"cache"`
	History  HistoryConfig `yaml:"history"`
	Journal  JournalConfig `yaml:"journal"`
	Limits   Limits        `yaml:"limits"`
	Portal   PortalConfig  `yaml:"portal"`

	// Unknown lists keys the plugin does not know (status warning).
	Unknown []string `yaml:"-"`
}

// BootstrapConfig seeds an empty policy.db.
type BootstrapConfig struct {
	// GroupActions seeds the action overrides of groups, rule-sets or "*":
	// enforce | observe | disabled. {"*": observe} caps every rule downward to observe.
	GroupActions map[string]string `yaml:"group_actions"`
	// GroupMasks seeds the mask mode of groups, rule-sets or "*":
	// token | alias | redact. {"*": alias} masks every rule that has an
	// alias source with fictional values of the same kind.
	GroupMasks map[string]string `yaml:"group_masks"`
	// ProviderCredentials is allow (default) or block: whether a request may
	// hand the provider a credential of its own to use, such as the token
	// of an MCP server. Either way it never reaches the journal.
	ProviderCredentials string `yaml:"provider_credentials"`
	// ObserveStrict rejects a request whose observe-only rules fail. By
	// default observe work is best-effort.
	ObserveStrict bool `yaml:"observe_strict"`
	// AuditRequired requires a durable synchronous journal write.
	AuditRequired bool `yaml:"audit_required"`
}

// Security is the seeded security policy: CLIProxyAPI always refuses what it
// cannot mask and every file operation.
func (b BootstrapConfig) Security() policystore.SecurityPolicy {
	return policystore.SecurityPolicy{ProviderCredentials: b.ProviderCredentials, ObserveStrict: b.ObserveStrict, AuditRequired: b.AuditRequired,
		OnUnsupported: policystore.Block, FileOperations: policystore.Block, Telemetry: policystore.TelemetryMask}
}

// removedKeys moved into the control plane or were retired; a configuration
// that still sets them is refused rather than silently running another policy.
// They are known keys, so the status never lists them as ignored.
var removedKeys = map[string]string{
	"mode":                   removedModeHint,
	"style":                  "bootstrap.group_masks (seed) or per-group and per-rule mask modes in the console",
	"rules":                  "rulesets (subscriptions) and console custom rules",
	"failure":                "bootstrap.observe_strict/audit_required (seed) or the console",
	"provider_credentials":   "bootstrap.provider_credentials (seed) or the console",
	"bootstrap.mode":         removedModeHint,
	"bootstrap.profile":      "bootstrap.group_actions and bootstrap.group_masks (seed) or the console",
	"bootstrap.mask_style":   "bootstrap.group_masks (seed) or per-group and per-rule mask modes in the console",
	"bootstrap.alias_domain": "the domain_suffix parameter of the rules' alias generators",
}

// removedModeHint maps the three values of the retired global mode.
const removedModeHint = "bootstrap.group_actions {'*': observe} for observe or bootstrap.group_masks {'*': redact} for redact (seed), or the console; mask is the default"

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
//
// Each problem is one "config: ..." line that names the key and a fixed
// reason but never a configured value: a value in the wrong place can be a
// secret, and register writes these lines to the host log and the status.
func ParseConfig(raw []byte) (Config, error) {
	var c Config
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := yaml.Unmarshal(raw, &c); err != nil {
			return Config{}, decodeError(err)
		}
	}
	c.applyDefaults()
	c.Unknown = unknownKeys(raw)
	var removed []error
	var top map[string]any
	if yaml.Unmarshal(raw, &top) == nil {
		bootstrap, _ := top["bootstrap"].(map[string]any)
		for _, k := range sortedKeys(removedKeys) {
			section, key := top, k
			if rest, ok := strings.CutPrefix(k, "bootstrap."); ok {
				section, key = bootstrap, rest
			}
			if _, ok := section[key]; ok {
				removed = append(removed, fmt.Errorf("config: %s was removed; use %s", k, removedKeys[k]))
			}
		}
	}
	return c, errors.Join(append(removed, c.validate())...)
}

// decodeError reports a YAML decoding failure without values, one line per
// problem (see yamlProblem).
func decodeError(err error) error {
	msgs := []string{err.Error()}
	var typeErr *yaml.TypeError
	if errors.As(err, &typeErr) && len(typeErr.Errors) > 0 {
		msgs = typeErr.Errors
	}
	errs := make([]error, len(msgs))
	for i, msg := range msgs {
		errs[i] = errors.New("config: " + yamlProblem(msg))
	}
	return errors.Join(errs...)
}

// yamlProblem rebuilds the yaml.v3 messages that carry configured text from
// their fixed parts. A type error quotes an excerpt of the value and names
// its tag, which may be a custom one ("line 3: cannot unmarshal !!str
// `secr...` into int"); an explicit tag makes yaml.v3 quote the whole value
// ("yaml: cannot decode !!str `secret` as a !!int"); an alias names its
// anchor ("yaml: unknown anchor 'secret' referenced"). What is kept is the
// line, a tag yaml.v3 defines and a Go type. Scanner and parser errors are
// fixed text with a line, and pass unchanged.
func yamlProblem(msg string) string {
	if line, rest, ok := strings.Cut(msg, ": cannot unmarshal "); ok && strings.HasPrefix(line, "line ") {
		if into := strings.LastIndex(rest, " into "); into >= 0 { // a Go type has no " into "
			return line + ": cannot unmarshal " + knownTag(rest[:into]) + rest[into:]
		}
	}
	if rest, ok := strings.CutPrefix(msg, "yaml: cannot decode "); ok {
		// The tag after "as a" is one yaml.v3 resolves itself.
		if as := strings.LastIndex(rest, " as a "); as >= 0 {
			return "yaml: cannot decode " + knownTag(rest[:as]) + rest[as:]
		}
	}
	switch {
	case strings.HasPrefix(msg, "yaml: unknown anchor "):
		return "yaml: unknown anchor referenced"
	case strings.HasPrefix(msg, "yaml: anchor ") && strings.HasSuffix(msg, " value contains itself"):
		return "yaml: anchor value contains itself"
	}
	return msg
}

// yamlTags are the tags yaml.v3 defines; any other tag was written in the
// configuration and may be a value.
var yamlTags = map[string]bool{"!!null": true, "!!bool": true, "!!str": true, "!!int": true, "!!float": true, "!!timestamp": true, "!!seq": true, "!!map": true, "!!binary": true, "!!merge": true}

// knownTag keeps the tag that starts "<tag> `<value>`" when yaml.v3 defines
// it and drops the rest.
func knownTag(tagAndValue string) string {
	if tag, _, _ := strings.Cut(tagAndValue, " "); yamlTags[tag] {
		return tag
	}
	return "a value"
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func (c *Config) applyDefaults() {
	if c.ID == "" {
		c.ID = defaultID
	}
	if c.Tenant == "" {
		c.Tenant = defaultTenant
	}
	setDefault(&c.Bootstrap.ProviderCredentials, policystore.Allow)
	if c.Strict == "" {
		c.Strict = StrictAuto
	}
	if c.Fallback == nil {
		on := true
		c.Fallback = &on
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
	b := c.Bootstrap
	for group, action := range b.GroupActions {
		if group == "" {
			errs = append(errs, errors.New("config: bootstrap.group_actions requires non-empty group, rule-set or '*'"))
			continue
		}
		if !policystore.ValidAction(action) {
			errs = append(errs, fmt.Errorf("config: bootstrap.group_actions.%s must be enforce, observe or disabled", group))
		}
	}
	for group, mode := range b.GroupMasks {
		if !policystore.ValidMaskMode(mode) {
			errs = append(errs, fmt.Errorf("config: bootstrap.group_masks.%s must be token, alias or redact", group))
		}
	}
	if b.ProviderCredentials != policystore.Allow && b.ProviderCredentials != policystore.Block {
		errs = append(errs, errors.New("config: bootstrap.provider_credentials must be allow or block"))
	}
	if err := ruleset.ValidateSubscriptions(c.RuleSets); err != nil {
		errs = append(errs, fmt.Errorf("config: rulesets: %w", err))
	}
	switch c.Strict {
	case StrictAuto, StrictOff, StrictRequired:
	default:
		errs = append(errs, errors.New("config: strict must be auto, off or required"))
	}
	if c.DataDir == "" {
		errs = append(errs, errors.New("config: data_dir is required"))
	} else if !filepath.IsAbs(c.DataDir) || filepath.Clean(c.DataDir) != c.DataDir {
		errs = append(errs, errors.New("config: data_dir must be a clean absolute path"))
	}
	if b.AuditRequired && c.Journal.Store == journalOff {
		errs = append(errs, errors.New("config: bootstrap.audit_required needs a durable journal (journal.store: console)"))
	}
	if c.Journal.AuditConcurrency < 0 || c.Journal.AuditTimeout < 0 {
		errs = append(errs, errors.New("config: journal.audit_timeout and journal.audit_concurrency must be positive"))
	}
	if _, ok := captureModes[c.Journal.Capture]; !ok {
		errs = append(errs, errors.New("config: journal.capture must be metadata, redacted or originals"))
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
