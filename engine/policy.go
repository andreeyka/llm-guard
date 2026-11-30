package engine

import (
	"context"
	"io/fs"
	"time"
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
type Layer struct {
	Name string
	YAML []byte
}

// FailurePolicy never turns a request failure into forwarding. Explicit ObserveMode
// is an inspection mode, not fail-open, and yields ForwardObserved only on success.
type FailurePolicy struct {
	ObserveBestEffort bool // Skip exhausted observe-only work, recording the reason.
	AuditRequired     bool // Require synchronous acceptance by a durable EventSink.
}

// ScalingLimit is min(HardCap, Base + PerKiB*ceil(decodedBodyBytes/1024)).
// Arithmetic saturates before the cap; HardCap must be positive. Zero is not
// unlimited. Compile rejects invalid limits rather than silently disabling them.
type ScalingLimit struct{ Base, PerKiB, HardCap uint64 }

// BudgetPolicy uses measured work accounting with the fast matcher only.
// Only Candidates and ScanBytes scale; every other limit is absolute and positive.
// ScanBytes includes verifier work; there is no separate VerificationBytes budget.
// Limits apply across the request, not independently per field. Cached work still
// incurs actual hashing/output work and replayable logical charges.
// Absolute measured limits must be calibrated together with MaxBodyBytes, field
// count, cache behavior and replacement expansion. They are independent work caps,
// not promises that every body smaller than MaxBodyBytes will fit every counter.
type BudgetPolicy struct {
	Candidates, ScanBytes                                     ScalingLimit
	InputMarkers, ItemHashBytes, FieldHashBytes, NewTextBytes uint64
	Occurrences, OutputBytes                                  uint64
	MaxBodyBytes, MaxPendingStreamBytes                       uint64
	MaxPendingFrames                                          uint64
	MaskTimeout, StreamIdleTimeout                            time.Duration // Zero adds no deadline to context.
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
type Coverage struct {
	Complete                                                      bool
	FieldsVisited, FieldsProtected, FieldsSkipped, ObserveSkipped uint64
	Work                                                          WorkCounters
	Reason                                                        string
}

// PolicySpec is copied and validated by Compile. Builtins is an optional source
// filesystem; compilation never reads CWD or downloads rules. Layers and named
// checks, boundaries, macros and structures are compiled into one policy.
type PolicySpec struct {
	Layers   []Layer
	Builtins fs.FS
	Mode     Mode
	Style    Style
	Failure  FailurePolicy
	Budget   BudgetPolicy
	Capture  CapturePolicy
}

// Policy is an immutable compiled rule set. Its zero value is unusable.
// Control owns the effective catalog/source snapshot, bound to Revision after
// successful Compile and atomically published with this policy. The engine does
// not expose compiled implementation details. See docs/engine/contract.md for the
// distinction between accepted source metadata and opaque executable semantics.
type Policy struct{}

// Compile validates and snapshots configuration; it currently refuses all input.
func Compile(context.Context, PolicySpec) (*Policy, error) { return nil, notImplemented() }

// Revision returns the policy identity; an uninitialized policy has no revision.
func (p *Policy) Revision() Revision { return "" }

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
type Engine struct{}

// New constructs an engine; the contract stub returns nil and a Fault.
func New(*Policy, Options, Dependencies) (*Engine, error) { return nil, notImplemented() }

// Reload atomically replaces policy for future Begin calls, retaining pinned ones.
func (e *Engine) Reload(context.Context, *Policy) error { return notImplemented() }

// Status describes readiness; zero Ready is an unavailable engine.
type Status struct {
	Ready           bool
	Revision        Revision
	ActiveExchanges uint64
	Fault           *Fault
}

// Status returns a snapshot without revealing sensitive configuration.
func (e *Engine) Status() Status { return Status{Fault: notImplemented()} }

// Close stops admission and releases engine resources within the context deadline.
// It does not close host-owned dependencies; the host drains exchanges first.
func (e *Engine) Close(context.Context) error { return notImplemented() }
