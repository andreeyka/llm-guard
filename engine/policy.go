package engine

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"io/fs"
	"math"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/andreeyka/llm-guard/engine/internal/builtin"
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/maskcore"
	"github.com/andreeyka/llm-guard/engine/internal/ruleset"
)

// Revision identifies an immutable compiled policy including all its settings.
type Revision string

// Mode selects rule processing; the empty value means MaskMode at compilation.
type Mode string

const (
	MaskMode    Mode = "mask"
	RedactMode  Mode = "redact"
	ObserveMode Mode = "observe"
)

// Style changes replacements, not which values the rules consider sensitive.
type Style struct {
	Aliases     bool   // Use fictional values where a registered generator exists.
	AliasDomain string // DNS suffix for fictional domain names.
}

// Layer supplies an ordered YAML overlay; later layers override earlier layers.
// Name is the logical file name diagnostics report; "console-rules.yaml" is the console
// layer and must come last.
type Layer struct {
	Name string
	YAML []byte
}

// FailurePolicy never turns a request failure into forwarding. Explicit ObserveMode
// is an inspection mode, not fail-open, and yields ForwardObserved only on success.
type FailurePolicy struct {
	// ObserveStrict rejects a request whose observe-only rules fail (budget,
	// error). By default observe work is best-effort: a failure is recorded in
	// Coverage.ObserveSkipped/Reason and never undoes completed masking.
	// Cancellation of the request context always rejects.
	ObserveStrict bool
	AuditRequired bool // Require synchronous acceptance by a durable EventSink.
}

// ScalingLimit is min(HardCap, Base + PerKiB*ceil(decodedBodyBytes/1024)).
// Arithmetic saturates before the cap. Base and HardCap must be positive and
// HardCap >= Base. Zero is not unlimited: Compile rejects invalid limits.
type ScalingLimit struct{ Base, PerKiB, HardCap uint64 }

// BudgetPolicy uses measured work accounting with the fast matcher only.
// Only Candidates and ScanBytes scale; every other limit is absolute and positive.
// ScanBytes includes verifier work; there is no separate VerificationBytes budget.
// Limits apply across the request, not independently per field. Cached work still
// incurs actual hashing/output work and replayable logical charges.
// Absolute measured limits must be calibrated together with MaxBodyBytes, field
// count, cache behavior and replacement expansion. They are independent work caps,
// not promises that every body smaller than MaxBodyBytes will fit every counter.
// DefaultBudget is the calibrated starting point; Compile never fills gaps.
type BudgetPolicy struct {
	Candidates, ScanBytes                                     ScalingLimit
	InputMarkers, ItemHashBytes, FieldHashBytes, NewTextBytes uint64
	Occurrences, OutputBytes                                  uint64
	MaxBodyBytes, MaxPendingStreamBytes                       uint64
	MaxPendingFrames                                          uint64
	MaskTimeout, StreamIdleTimeout                            time.Duration // Zero adds no deadline to context.
}

// DefaultBudget is the single source of budget defaults, calibrated in measured
// units on 2 MiB code and log histories (S1): about 8 KiB scanned and 9
// candidates per KiB of code, 21 KiB and 90 per KiB of logs, each well inside
// its limit, while pathological dense input stops at the caps. Decoded request
// bodies are bounded at 32 MiB, held stream data at 4 MiB and 8192 frames.
// Hosts start from it and override fields; zero fields are invalid, not defaults.
func DefaultBudget() BudgetPolicy {
	w := domain.DefaultWorkPolicy()
	scaling := func(s domain.ScalingLimit) ScalingLimit {
		return ScalingLimit{Base: uint64(s.Base), PerKiB: uint64(s.PerKiB), HardCap: uint64(s.HardCap)}
	}
	return BudgetPolicy{
		Candidates: scaling(w.Candidates), ScanBytes: scaling(w.ScanBytes),
		InputMarkers: uint64(w.Tokens), ItemHashBytes: uint64(w.ItemHashBytes), FieldHashBytes: uint64(w.FieldHashBytes),
		NewTextBytes: uint64(w.NewTextBytes), Occurrences: uint64(w.Occurrences), OutputBytes: uint64(w.OutputBytes),
		MaxBodyBytes: 32 << 20, MaxPendingStreamBytes: 4 << 20, MaxPendingFrames: 8192,
	}
}

// WorkCounters reports measured work; OutputBytes is the peak output size.
type WorkCounters struct {
	Candidates, ScanBytes, InputMarkers         uint64
	ItemHashBytes, FieldHashBytes, NewTextBytes uint64
	Occurrences, OutputBytes                    uint64
}

// Coverage describes traversal of format-defined model-visible fields, not every JSON member.
// Complete is required for ForwardProtected. ObserveSkipped does not invalidate
// completed masking, but Reason must explain skipped observe work. Unknown
// item types inside model-visible content/parts/input containers are uncovered.
// Unknown scalar configuration members outside these containers (e.g. metadata,
// cache configuration) are not fields and do not invalidate Complete. The format
// walker registry defines container membership; unknown types within a container
// refuse instead of guessing. ObserveMode Complete means inspection completed,
// NOT protection: FieldsProtected remains zero and action is ForwardObserved.
// FieldsVisited counts fields the rules read (cached fragments included);
// FieldsProtected counts distinct field paths that received a replacement.
type Coverage struct {
	Complete                                                      bool
	FieldsVisited, FieldsProtected, FieldsSkipped, ObserveSkipped uint64
	Work                                                          WorkCounters
	Reason                                                        string
}

// PolicySpec is copied and validated by Compile. Builtins is an optional source
// filesystem; nil selects the embedded built-in catalog (engine/rules).
// Compilation never reads CWD or downloads rules. Layers and named checks, boundaries,
// macros and structures are compiled into one policy.
type PolicySpec struct {
	// RevisionSalt binds the revision to a host instance. Compile only hashes
	// these bytes; it does not retain them or change evaluation behavior.
	// Nonempty salts produce s1- prefixed revisions. Nil and empty preserve
	// the revision of an unsalted specification.
	RevisionSalt []byte
	// IgnoreExceptions compiles the rules without any catalog exception, for
	// previews by principals who may not see exceptions. False preserves exceptions.
	IgnoreExceptions bool
	Layers           []Layer
	Builtins         fs.FS
	Mode             Mode
	Style            Style
	Failure          FailurePolicy
	Budget           BudgetPolicy
	Capture          CapturePolicy
	// ProviderCredentials decides on requests that hand the provider a
	// credential of its own to use, such as the token of an MCP server it
	// calls (the provider_credential role of the format registry). Empty
	// is ProviderCredentialsAllow.
	ProviderCredentials CredentialPolicy
}

// CredentialPolicy is the policy on provider credentials. Either way their
// originals never reach a captured body, a finding or an event.
type CredentialPolicy string

const (
	// ProviderCredentialsAllow forwards a provider credential as is.
	ProviderCredentialsAllow CredentialPolicy = "allow"
	// ProviderCredentialsBlock refuses a request that carries one
	// (CodeProviderCredential).
	ProviderCredentialsBlock CredentialPolicy = "block"
)

// Policy is an immutable compiled rule set. Its zero value is unusable.
// Control owns the effective catalog/source snapshot, bound to Revision after
// successful Compile and atomically published with this policy. The engine does
// not expose compiled implementation details. See docs/engine/contract.md for the
// distinction between accepted source metadata and opaque executable semantics.
type Policy struct {
	set      *ruleset.Set
	revision Revision
	mode     Mode
	style    Style
	failure  FailurePolicy
	budget   BudgetPolicy
	work     domain.WorkPolicy
	capture  CapturePolicy
	creds    CredentialPolicy
}

// settings is the part of a policy outside its rules that Revision covers.
type settings struct {
	IgnoreExceptions bool `json:",omitempty"`
	Mode             Mode
	Style            Style
	Failure          FailurePolicy
	Budget           BudgetPolicy
	Capture          CapturePolicy
	Creds            CredentialPolicy
}

// Compile validates and snapshots configuration. Errors are *Fault with
// Diagnostics locating the offending layer, rule and field when known.
func Compile(ctx context.Context, spec PolicySpec) (*Policy, error) {
	if err := ctx.Err(); err != nil {
		return nil, contextFault(StageCompile, err)
	}
	mode := spec.Mode
	if mode == "" {
		mode = MaskMode
	}
	var problems []Diagnostic
	switch mode {
	case MaskMode, RedactMode, ObserveMode:
	default:
		problems = append(problems, Diagnostic{Code: "invalid_mode", Field: "mode", Message: "mode must be mask, redact or observe"})
	}
	work, budgetProblems := workPolicy(spec.Budget)
	problems = append(problems, budgetProblems...)
	creds := cmp.Or(spec.ProviderCredentials, ProviderCredentialsAllow)
	if creds != ProviderCredentialsAllow && creds != ProviderCredentialsBlock {
		problems = append(problems, Diagnostic{Code: "invalid_provider_credentials", Field: "provider_credentials", Message: "provider_credentials must be allow or block"})
	}
	if spec.Capture.Mode > CaptureOriginals {
		problems = append(problems, Diagnostic{Code: "invalid_capture", Field: "capture.mode", Message: "unknown capture mode"})
	}
	if len(problems) > 0 {
		return nil, &Fault{Code: CodeInvalidPolicy, Stage: StageCompile, Diagnostics: problems}
	}
	files := make([]catalog.LayerFile, len(spec.Layers))
	for i, l := range spec.Layers {
		if l.Name == catalog.ConsoleFile && i != len(spec.Layers)-1 {
			return nil, &Fault{Code: CodeInvalidPolicy, Stage: StageCompile, Diagnostics: []Diagnostic{{
				Code: "invalid_layer", Field: "layers[" + strconv.Itoa(i) + "].name", Message: "console layer must come last"}}}
		}
		if l.Name == "" {
			return nil, &Fault{Code: CodeInvalidPolicy, Stage: StageCompile, Diagnostics: []Diagnostic{{
				Code: "invalid_layer", Field: "layers[" + strconv.Itoa(i) + "].name", Message: "every layer needs a name"}}}
		}
		files[i] = catalog.LayerFile{Name: l.Name, Data: append([]byte(nil), l.YAML...)}
	}
	builtins := spec.Builtins
	if builtins == nil {
		builtins = builtin.FS
	}
	p := &Policy{mode: mode, style: spec.Style, failure: spec.Failure, budget: spec.Budget, work: work, capture: spec.Capture, creds: creds}
	bound := []any{settings{spec.IgnoreExceptions, mode, spec.Style, spec.Failure, spec.Budget, spec.Capture, creds}}
	if len(spec.RevisionSalt) != 0 {
		bound = append(bound, spec.RevisionSalt)
	}
	set, err := ruleset.Compile(ruleset.Input{Context: ctx, Builtins: builtins, Layers: files, IgnoreExceptions: spec.IgnoreExceptions, Bound: bound})
	if err := ctx.Err(); err != nil {
		return nil, contextFault(StageCompile, err)
	}
	if err != nil {
		return nil, &Fault{Code: CodeInvalidPolicy, Stage: StageCompile, Diagnostics: diagnostics(err)}
	}
	p.set, p.revision = set, Revision(set.Revision)
	if len(spec.RevisionSalt) != 0 {
		p.revision = Revision("s1-" + string(p.revision))
	}
	return p, nil
}

// workPolicy converts and validates a budget; every problem is reported.
func workPolicy(b BudgetPolicy) (domain.WorkPolicy, []Diagnostic) {
	var problems []Diagnostic
	bad := func(field, message string) {
		problems = append(problems, Diagnostic{Code: "invalid_budget", Field: "budget." + field, Message: message})
	}
	count := func(field string, n uint64) int {
		if n == 0 || n >= math.MaxInt {
			bad(field, "must be positive and below the platform maximum")
			return 0
		}
		return int(n)
	}
	scaling := func(field string, s ScalingLimit) domain.ScalingLimit {
		if s.Base == 0 || s.HardCap < s.Base || s.HardCap >= math.MaxInt || s.PerKiB >= math.MaxInt {
			bad(field, "needs 0 < base <= hard_cap")
			return domain.ScalingLimit{}
		}
		return domain.ScalingLimit{Base: int(s.Base), PerKiB: int(s.PerKiB), HardCap: int(s.HardCap)}
	}
	w := domain.WorkPolicy{
		ScanBytes: scaling("scan_bytes", b.ScanBytes), Candidates: scaling("candidates", b.Candidates),
		Tokens: count("input_markers", b.InputMarkers), ItemHashBytes: count("item_hash_bytes", b.ItemHashBytes),
		FieldHashBytes: count("field_hash_bytes", b.FieldHashBytes), NewTextBytes: count("new_text_bytes", b.NewTextBytes),
		Occurrences: count("occurrences", b.Occurrences), OutputBytes: count("output_bytes", b.OutputBytes),
	}
	count("max_body_bytes", b.MaxBodyBytes)
	count("max_pending_stream_bytes", b.MaxPendingStreamBytes)
	count("max_pending_frames", b.MaxPendingFrames)
	if b.MaskTimeout < 0 {
		bad("mask_timeout", "must not be negative")
	}
	if b.StreamIdleTimeout < 0 {
		bad("stream_idle_timeout", "must not be negative")
	}
	return w, problems
}

// diagnostics turns a catalog failure into safe, located problems. A rule
// source error never carries request data; its text names the rule source.
func diagnostics(err error) []Diagnostic {
	d := Diagnostic{Code: "invalid_rules", Message: "the rule layers could not be compiled"}
	var le *catalog.LayerError
	if errors.As(err, &le) {
		d.File = le.File
	}
	var ce *catalog.ConfigError
	if errors.As(err, &ce) {
		d.Code, d.Rule, d.Field, d.Detail, d.Message = string(ce.Kind), string(ce.RuleID), ce.Field, ce.Detail, ce.Kind.Description()
	} else if le != nil {
		d.Code, d.Detail = "invalid_file", le.Err.Error()
	}
	return []Diagnostic{d}
}

// Revision returns the policy identity; an uninitialized policy has no revision.
func (p *Policy) Revision() Revision {
	if p == nil {
		return ""
	}
	return p.revision
}

// Mode returns the compiled processing mode.
func (p *Policy) Mode() Mode {
	if p == nil {
		return ""
	}
	return p.mode
}

func (p *Policy) usable() bool { return p != nil && p.set != nil }

// CacheOptions bounds the engine-owned cache. Zero MaxBytes or MaxEntries disables
// caching. Enabled caches require positive TTL and isolate scope, key epoch,
// revision, mode, style, format and field context.
type CacheOptions struct {
	MaxBytes, MaxEntries uint64
	TTL                  time.Duration
}

// Options configures process-local resources, not rule sensitivity.
type Options struct{ Cache CacheOptions }

// Dependencies are concurrency-safe services owned by the host. Nil State disables
// continuation (parent IDs then fail); nil Events is allowed only when audit is
// optional. Keys is required for mask mode. Nil Clock means time.Now.
type Dependencies struct {
	State         StateStore
	Events        EventSink
	Keys          KeyProvider
	Fingerprinter Fingerprinter // Optional host-owned pre-redaction fingerprint service.
	Clock         func() time.Time
}

// Engine owns live policy publication and bounded caches. Its zero value refuses.
type Engine struct {
	policy   atomic.Pointer[Policy]
	deps     Dependencies
	cache    *maskcore.Cache
	instance string
	active   atomic.Int64
	closed   atomic.Bool
	reload   sync.Mutex
}

// New constructs an engine for an initial compiled policy.
func New(p *Policy, o Options, d Dependencies) (*Engine, error) {
	if !p.usable() {
		return nil, &Fault{Code: CodeInvalidPolicy, Stage: StageNew, Reason: "policy is not compiled"}
	}
	if err := d.accepts(p); err != nil {
		return nil, err
	}
	if d.Clock == nil {
		d.Clock = time.Now
	}
	e := &Engine{deps: d, instance: rand.Text()}
	c := o.Cache
	if c.MaxBytes != 0 && c.MaxEntries != 0 {
		if c.TTL <= 0 || c.MaxBytes >= math.MaxInt || c.MaxEntries >= math.MaxInt {
			return nil, &Fault{Code: CodeInvalidOptions, Stage: StageNew, Diagnostics: []Diagnostic{{
				Code: "invalid_cache", Field: "cache", Message: "an enabled cache needs a positive TTL and bounded size"}}}
		}
		e.cache = maskcore.NewCache(maskcore.CacheLimits{MaxBytes: int(c.MaxBytes), MaxEntries: int(c.MaxEntries), TTL: c.TTL}, d.Clock)
	}
	e.policy.Store(p)
	return e, nil
}

// accepts checks that the dependencies can serve a policy.
func (d Dependencies) accepts(p *Policy) error {
	switch {
	case p.mode == MaskMode && d.Keys == nil:
		return &Fault{Code: CodeInvalidOptions, Stage: StageNew, Reason: "mask mode needs a key provider"}
	case p.failure.AuditRequired && d.Events == nil:
		return &Fault{Code: CodeInvalidOptions, Stage: StageNew, Reason: "required audit needs an event sink"}
	}
	return nil
}

// Reload atomically replaces policy for future Begin calls, retaining pinned ones.
func (e *Engine) Reload(ctx context.Context, p *Policy) error {
	if !e.ready() {
		return &Fault{Code: CodeUnavailable, Stage: StageReload}
	}
	if err := ctx.Err(); err != nil {
		return contextFault(StageReload, err)
	}
	if !p.usable() {
		return &Fault{Code: CodeInvalidPolicy, Stage: StageReload, Reason: "policy is not compiled"}
	}
	if err := e.deps.accepts(p); err != nil {
		f := err.(*Fault)
		f.Stage = StageReload
		return f
	}
	e.reload.Lock()
	defer e.reload.Unlock()
	if e.closed.Load() {
		return &Fault{Code: CodeUnavailable, Stage: StageReload, Reason: "engine closed"}
	}
	e.policy.Store(p)
	return nil
}

func (e *Engine) ready() bool { return e != nil && e.policy.Load() != nil }

// Status describes readiness; zero Ready is an unavailable engine.
type Status struct {
	Ready           bool
	Revision        Revision
	ActiveExchanges uint64
	Fault           *Fault
}

// Status returns a snapshot without revealing sensitive configuration.
func (e *Engine) Status() Status {
	if !e.ready() {
		return Status{Fault: &Fault{Code: CodeUnavailable, Stage: StageStatus}}
	}
	s := Status{Ready: !e.closed.Load(), Revision: e.policy.Load().revision, ActiveExchanges: uint64(max(e.active.Load(), 0))}
	if !s.Ready {
		s.Fault = &Fault{Code: CodeUnavailable, Stage: StageStatus, Reason: "engine closed"}
	}
	return s
}

// Close stops admission and releases engine resources within the context deadline.
// It does not close host-owned dependencies; the host drains exchanges first.
// Exchanges already begun keep working without the cache. Close is idempotent.
func (e *Engine) Close(ctx context.Context) error {
	if !e.ready() {
		return &Fault{Code: CodeUnavailable, Stage: StageClose}
	}
	e.reload.Lock()
	defer e.reload.Unlock()
	if e.closed.Swap(true) {
		return nil
	}
	if e.cache != nil {
		e.cache.Close()
	}
	if err := ctx.Err(); err != nil {
		return contextFault(StageClose, err)
	}
	return nil
}
