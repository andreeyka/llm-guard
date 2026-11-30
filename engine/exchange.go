package engine

import "context"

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
type Correlation struct{ ExchangeID, HostRequestID, TraceID string }

// Document contains decoded bytes in exactly the declared format and operation.
// Mask requires both to equal BeginRequest; neither is inferred from another body.
type Document struct {
	Format    Format
	Operation Operation
	Body      []byte
}

// Fault is a safe diagnostic without secrets, raw payloads or dependency errors.
// A nil *Fault means no fault. Data-path faults always accompany refusal actions.
type Fault struct{ Code, Stage, Reason string }

// Error implements error for control-plane and dependency failure reporting.
func (f Fault) Error() string { return f.Code }

func notImplemented() *Fault { return &Fault{Code: "not_implemented"} }

// RequestAction authorizes only a completely processed request.
type RequestAction uint8

const (
	Reject           RequestAction = iota // Safe zero: do not forward any bytes.
	ForwardProtected                      // Forward exactly the returned Body, even when Changed is false.
)

// ResponseAction is deliberately distinct from RequestAction.
type ResponseAction uint8

const (
	Abort   ResponseAction = iota // Safe zero: emit nothing and terminate transport.
	Deliver                       // Emit the returned body/frames in order; never substitute input bytes.
	Hold                          // Emit nothing and await more input; valid only for Stream.Push.
)

// BeginRequest pins policy and trusted context before the request body is read.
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
// Its zero value and nil receiver refuse data operations.
type Exchange struct{}

// Revision returns the pinned revision, or empty for an unusable exchange.
func (x *Exchange) Revision() Revision { return "" }

// RequestResult is usable only with ForwardProtected, Complete coverage and no fault.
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

// Body returns a caller-owned copy of the successfully protected request, or nil
// before success. It confers no authority without the successful Mask result.
func (x *Exchange) Body() []byte { return nil }

// Digest returns SHA-256 of exactly Body, or all zeros before successful Mask.
// The host compares format/operation/scope/ownership separately. A digest alone
// never authorizes forwarding, including an all-zero digest from this stub.
func (x *Exchange) Digest() [32]byte { return [32]byte{} }

// Framing identifies response framing. Auto resolves from buffered input and
// refuses ambiguous/unsupported framing within pending limits. JSONDocument means
// one complete bare JSON event per Push; RawSSE accepts arbitrary byte fragments.
type Framing uint8

const (
	Auto Framing = iota
	RawSSE
	JSONDocument
)

// ResponseInfo describes actual response bytes, not the original request format.
// Unsupported or mismatching protocol formats abort; the engine does not translate.
type ResponseInfo struct {
	Format     Format
	StatusCode int
	Framing    Framing
}

// ResponseResult permits Deliver or Abort, never Hold on a buffered response.
type ResponseResult struct {
	Action   ResponseAction
	Body     []byte
	Changed  bool
	Coverage Coverage
	Fault    *Fault
}

// Restore processes one buffered response after a successful Mask, exclusively
// of StartStream. On failure it returns Abort with no body, including no original.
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

// Delivery deliberately has no delivery levels or speculative byte counters.
type Delivery struct {
	Outcome    Outcome
	StatusCode int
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

// StartStream chooses the streaming response path after successful Mask.
func (x *Exchange) StartStream(context.Context, ResponseInfo) StreamStart {
	return StreamStart{Fault: notImplemented()}
}

// StreamResult carries zero to many ordered frames. Deliver may have zero frames
// at clean terminal completion. Hold has no output and no fault; Abort has a fault
// and no output. PendingBytes counts bytes retained across all logical lanes.
type StreamResult struct {
	Action       ResponseAction
	Output       [][]byte
	PendingBytes int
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

// Finish flushes a valid clean tail before transport closes. Incomplete marker,
// malformed framing, cancellation or upstream failure aborts without emitting
// held original bytes. Finish is idempotent: subsequent calls emit no frames.
func (s *Stream) Finish(context.Context, StreamEnd) StreamResult {
	return StreamResult{Fault: notImplemented()}
}
