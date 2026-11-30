package engine

import (
	"context"
	"sync"
)

// Format binds a payload to a protocol; unknown formats are rejected.
type Format string

const (
	OpenAIChat      Format = "openai-chat"
	OpenAIResponses Format = "openai-responses"
	Claude          Format = "claude"
	Gemini          Format = "gemini"
)

// Operation identifies a protocol operation independently of URL routing.
type Operation string

const (
	Generate    Operation = "generate"
	CountTokens Operation = "count_tokens"
)

// Scope identifies a trusted history namespace. Backend MUST include provider,
// format and credential identity (a non-secret stable identifier), so two API
// credentials cannot share response IDs. Tenant is stable across marker-key
// rotation. Scope is supplied by the host, never taken from untrusted JSON.
type Scope struct{ Tenant, Client, Backend string }

// Correlation links host events without implying retry or execution ownership.
// ExchangeID must be unique per exchange; HostRequestID may repeat across retries.
// AttemptID is an opaque host-supplied execution-attempt identity, pinned at Begin
// and copied unchanged into events. Empty means unknown, never derive it from
// TraceID or event sequence. Reusing an Exchange does not create another attempt;
// hosts needing separate retry attribution must use a separate exchange/lifecycle.
type Correlation struct{ ExchangeID, HostRequestID, TraceID, AttemptID string }

// Document contains decoded bytes in exactly the declared format and operation.
// Mask requires both to equal BeginRequest; neither is inferred from another body.
type Document struct {
	Format    Format
	Operation Operation
	Body      []byte
}

// Fault is a safe diagnostic without secrets, raw payloads or dependency errors.
// A nil *Fault means no fault. Only PassUpstream may carry a diagnostic Fault
// together with output; every request Fault and every other response Fault refuses.
type Fault struct {
	Code, Stage, Reason string
	Diagnostics         []Diagnostic
}

// Diagnostic is a machine-addressable, safe problem description for editors and
// control adapters. Code is stable; Field is a schema field path, Rule a rule ID,
// File a logical Layer.Name (not an arbitrary host filesystem path). Empty locator
// fields mean unknown. Detail and Message are sanitized explanatory text, never
// raw payloads, secret values, dependency errors or stack traces. Consumers must
// not parse Message to invent locators. Compile/New/Reload errors use *Fault with
// Diagnostics when available; editor validation uses the same type directly.
type Diagnostic struct{ Code, Field, Rule, File, Detail, Message string }

// Error implements error for control-plane and dependency failure reporting.
// Success paths must still return a literal nil error, never a typed-nil *Fault.
func (f *Fault) Error() string {
	if f == nil {
		return ""
	}
	return f.Code
}

func notImplemented() *Fault { return &Fault{Code: "not_implemented"} }

// RequestAction authorizes only a completely processed request.
type RequestAction uint8

const (
	Reject           RequestAction = iota // Safe zero: do not forward any bytes.
	ForwardProtected                      // Forward exactly the returned Body, even when Changed is false.
	ForwardObserved                       // Explicit ObserveMode only: inspected but unprotected; never an error fallback.
)

// ResponseAction is deliberately distinct from RequestAction.
type ResponseAction uint8

const (
	Abort        ResponseAction = iota // Safe zero: emit nothing and terminate transport.
	Deliver                            // Emit the returned body/frames in order; never substitute input bytes.
	Hold                               // Emit nothing and await more input; valid only for Stream.Push.
	PassUpstream                       // Emit only returned unmodified upstream bytes; Partial=true, optional diagnostic Fault.
)

// BeginRequest pins policy and trusted context before the request body is read.
// Tenant/Client are required. Backend may be empty until BindBackend; this forbids
// history access and scope-dependent replacement caching until it is bound.
type BeginRequest struct {
	Scope       Scope
	Correlation Correlation
	Format      Format
	Operation   Operation
	EndpointID  string
	Streaming   bool
}

// BeginResult refuses admission when Exchange is nil or Fault is non-nil.
type BeginResult struct {
	Exchange *Exchange
	Fault    *Fault
}

// Begin starts a sequential exchange; the stub never admits one.
func (e *Engine) Begin(context.Context, BeginRequest) BeginResult {
	return BeginResult{Fault: notImplemented()}
}

// Exchange pins a policy, scope, key and transactional replacement pairs.
// Its zero value and nil receiver refuse data operations. Do not copy an Exchange.
// All methods and its Stream share an internal mutex; callers need not prevent
// data races. State validation happens under that lock: racing duplicate Mask or
// Restore calls fail invalid_state. Finish remains idempotent. Hosts still own
// ordering (the lock cannot decide whether EOF precedes a chunk).
type Exchange struct{ mu sync.Mutex }

// BindingResult authorizes use of the bound namespace only when Bound and no Fault.
type BindingResult struct {
	Bound bool
	Fault *Fault
}

// BindBackend binds the actual provider/format/credential namespace once. It may
// run before Mask, or after Mask only for a request without a parent ID, before
// Restore/StartStream and before any persistence. Rebinding the same ID is a no-op;
// a different ID is a terminal backend_mismatch refusal, including credential
// failover on retries. Mask with a parent ID and no Backend rejects. A host unable
// to attest the selected credential must disable continuity and must not publish
// history; it cannot use a guessed/shared Backend. KeyProvider must support empty
// Backend during initial masking (tenant/client key), or reject admission.
func (x *Exchange) BindBackend(context.Context, string) BindingResult {
	return BindingResult{Fault: notImplemented()}
}

// Revision returns the pinned revision, or empty for an unusable exchange.
func (x *Exchange) Revision() Revision { return "" }

// RequestResult requires complete coverage and no fault. ForwardObserved requires
// explicit ObserveMode and does not claim protection; all failures still Reject.
type RequestResult struct {
	Action   RequestAction
	Body     []byte
	Changed  bool
	Coverage Coverage
	Fault    *Fault
}

// Mask may be called once, including a failed attempt. A second call is a terminal
// invalid_state refusal and must never remask the protected body with fresh pairs.
// Failure discards all staged output and pairs; it does not return original bytes.
func (x *Exchange) Mask(context.Context, Document) RequestResult {
	return RequestResult{Fault: notImplemented()}
}

// Body returns a caller-owned copy of the successful Mask result, or nil
// before success. It confers no authority without the successful Mask result.
func (x *Exchange) Body() []byte { return nil }

// Digest returns SHA-256 of exactly Body, or all zeros before successful Mask.
// The host compares format/operation/scope/ownership separately. A digest alone
// never authorizes forwarding, including an all-zero digest from this stub.
func (x *Exchange) Digest() [32]byte { return [32]byte{} }

// VerificationResult verifies protected/observed payload handoff, not permission
// to bypass admission. Scope, backend binding and executor ownership remain host duties.
type VerificationResult struct {
	Verified bool
	Fault    *Fault
}

// Verify checks the successful Mask output's format, operation and SHA-256 digest
// (constant-time digest comparison). It never remasks and refuses before success.
func (x *Exchange) Verify(context.Context, Document) VerificationResult {
	return VerificationResult{Fault: notImplemented()}
}

// Framing identifies response framing. Auto resolves from buffered input within
// pending limits; unrecognized input switches to PassUpstream. JSONDocument means
// one complete bare JSON event per Push; RawSSE accepts arbitrary byte fragments.
type Framing uint8

const (
	FramingInvalid Framing = iota // Missing framing is refused; Auto is explicit.
	Auto
	RawSSE
	JSONDocument
)

// ResponseInfo describes actual response bytes, not the original request format.
// Unsupported or mismatching protocol formats abort; the engine does not translate.
type ResponseInfo struct {
	Format     Format
	StatusCode int
	Framing    Framing
	MediaType  string // Parsed Content-Type; empty means absent/unparseable (non-JSON pass-through).
}

// ResponseResult permits Deliver, PassUpstream or Abort, never Hold. PassUpstream
// has Partial=true, Changed=false, and a detached exact copy of upstream input.
type ResponseResult struct {
	Action   ResponseAction
	Body     []byte
	Changed  bool
	Partial  bool
	Coverage Coverage
	Fault    *Fault
}

// Restore processes one buffered response after a successful Mask, exclusively
// of StartStream. Non-2xx or non-JSON media types pass upstream unchanged without
// restoration. Recoverable parse/restore failure also returns PassUpstream with a
// diagnostic Fault. Invalid lifecycle/identity, cancellation and required-audit
// failures Abort without bytes. Invalid/missing status or framing
// refuses; the host must supply actual response metadata, never infer another body.
func (x *Exchange) Restore(context.Context, ResponseInfo, []byte) ResponseResult {
	return ResponseResult{Fault: notImplemented()}
}

// Outcome is the host's actual delivery result, not an engine estimate.
type Outcome uint8

const (
	DeliveryRejected Outcome = iota
	DeliverySucceeded
	DeliveryFailed
	DeliveryCanceled
)

// Delivery has no delivery levels. WrittenBytes is optional, measured in the exact
// concatenated engine output byte coordinate space (including SSE framing). If
// the host translates/re-encodes output and cannot map the offset, Known is false.
// CPA normally reports unknown. Known bytes filter restored findings to fully
// written spans, including client cancellation; they do not authorize publication.
type Delivery struct {
	Outcome           Outcome
	StatusCode        int
	WrittenBytes      uint64
	WrittenBytesKnown bool
}

// Completion reports cleanup/history publication. Done=false is never success.
type Completion struct {
	Done  bool
	Fault *Fault
}

// Finish is idempotent and publishes history only for an eligible, successfully
// processed and delivered response. Failed/canceled delivery cannot publish child
// secrets. It never emits stream bytes and must follow Stream.Finish if started.
func (x *Exchange) Finish(context.Context, Delivery) Completion {
	return Completion{Fault: notImplemented()}
}

// Stream is the sequential streaming half of an Exchange; it never owns transport.
type Stream struct{}

// StreamStart refuses streaming when Stream is nil or Fault is non-nil.
type StreamStart struct {
	Stream *Stream
	Fault  *Fault
}

// StartStream chooses the streaming response path after successful Mask. Non-2xx
// and non-SSE/non-JSON media types start in PassUpstream mode; metadata validation
// (including explicit framing and matching format) still precedes this decision.
func (x *Exchange) StartStream(context.Context, ResponseInfo) StreamStart {
	return StreamStart{Fault: notImplemented()}
}

// StreamResult carries zero to many ordered frames. Deliver may have zero frames
// at clean terminal completion. Hold has no output and no fault; Abort has a fault
// and no output. PassUpstream has Partial=true and may carry a diagnostic Fault;
// it flushes exact retained upstream bytes from the first un-emitted input byte,
// then stays in pass-through for subsequent Push calls. Never duplicate an emitted
// prefix or reconstruct raw bytes from restored text. PendingBytes is all lanes.
type StreamResult struct {
	Action       ResponseAction
	Output       [][]byte
	PendingBytes uint64
	Partial      bool
	Fault        *Fault
}

// Push consumes a chunk; raw SSE may split at any UTF-8, JSON or marker byte.
// Choice/tool lanes remain isolated. A Hold result is explicit, never zero action.
func (s *Stream) Push(context.Context, []byte) StreamResult {
	return StreamResult{Fault: notImplemented()}
}

// EndKind states why no further upstream input will arrive; zero is failure.
type EndKind uint8

const (
	UpstreamFailure EndKind = iota
	CleanEOF
	ClientCanceled
	DeadlineExceeded
)

// StreamEnd carries a safe cause; final upstream payload must be Push-ed first.
type StreamEnd struct {
	Kind  EndKind
	Fault *Fault
}

// Finish flushes a valid clean tail before transport closes. Incomplete markers,
// parse failures, provider refusal/error events and pending-limit failures switch
// to PassUpstream with the exact retained upstream bytes, Partial=true. Upstream
// failure may flush that retained prefix but never synthesizes a successful EOF.
// Client cancellation/deadline aborts without output. No partial/pass-through
// response publishes child history. Repeated Finish emits no frames.
func (s *Stream) Finish(context.Context, StreamEnd) StreamResult {
	return StreamResult{Fault: notImplemented()}
}
