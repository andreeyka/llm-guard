package engine

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"strings"
	"sync"
	"time"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/maskcore"
	"github.com/andreeyka/llm-guard/engine/internal/protocol"
	"github.com/andreeyka/llm-guard/engine/internal/state"
)

// Format binds a payload to a protocol; unknown formats are rejected.
type Format string

const (
	OpenAIChat      Format = "openai-chat"
	OpenAIResponses Format = "openai-responses"
	Claude          Format = "claude"
	Gemini          Format = "gemini"
	// JSON is a JSON object or array without a model protocol (telemetry,
	// cloud tasks): every string value is read by the rules. Its operations
	// are never restored, so it carries no Generate or Complete.
	JSON Format = "json"
	// OTLPLogs, OTLPMetrics and OTLPTraces are OpenTelemetry v1 exports.
	// They accept application/json (object root) or application/x-protobuf
	// (Document.MediaType) and are never restored.
	OTLPLogs    Format = "otlp-logs"
	OTLPMetrics Format = "otlp-metrics"
	OTLPTraces  Format = "otlp-traces"
)

func (f Format) isOTLP() bool {
	return f == OTLPLogs || f == OTLPMetrics || f == OTLPTraces
}

func (f Format) valid() bool {
	return f == OpenAIChat || f == OpenAIResponses || f == Claude || f == Gemini || f == JSON || f.isOTLP()
}

// Operation identifies a protocol operation independently of URL routing.
// Every operation masks its request the same way, by the format registry;
// Generate and Complete restore their responses, the others carry no marker
// this exchange issued back to the client: their responses are delivered as
// sent.
type Operation string

const (
	// Generate asks the model for an answer, restored in the response.
	Generate Operation = "generate"
	// CountTokens counts the tokens of a request (Claude count_tokens,
	// Responses input_tokens, Gemini countTokens).
	CountTokens Operation = "count_tokens"
	// Complete is a legacy text completion or fill-in-the-middle (prompt,
	// suffix): masked, and its answer (choices[].text) restored like a
	// generation's.
	Complete Operation = "complete"
	// Embed turns input into vectors (embeddings, embedContent).
	Embed Operation = "embed"
	// Store hands the provider items to keep, such as the items of a
	// Responses conversation.
	Store Operation = "store"
)

// restored reports whether the answer to the operation carries text the
// model wrote from masked input: Generate and Complete.
func (op Operation) restored() bool { return op == Generate || op == Complete }

// Valid reports whether the engine knows the operation.
func (op Operation) Valid() bool {
	switch op {
	case Generate, CountTokens, Complete, Embed, Store:
		return true
	}
	return false
}

// Scope identifies a trusted history namespace. Backend MUST include provider,
// format and credential identity (a non-secret stable identifier), so two API
// credentials cannot share response IDs. Tenant is stable across marker-key
// rotation. Scope is supplied by the host, never taken from untrusted JSON.
type Scope struct{ Tenant, Client, Backend string }

// Correlation links host events without implying retry or execution ownership.
// ExchangeID must be unique per exchange; empty means the engine assigns a
// random one. HostRequestID may repeat across retries. AttemptID is an opaque
// host-supplied execution-attempt identity, set at Begin or bound once later
// with BindAttempt, and copied unchanged into events. Empty means unknown, never
// derive it from TraceID or event sequence. Reusing an Exchange does not create
// another attempt; hosts needing separate retry attribution must use a
// separate exchange/lifecycle.
type Correlation struct{ ExchangeID, HostRequestID, TraceID, AttemptID string }

// Document contains decoded bytes in exactly the declared format and operation.
// Mask requires both to equal BeginRequest; neither is inferred from another body.
type Document struct {
	Format    Format
	Operation Operation
	// MediaType selects the wire encoding for formats that carry more than one
	// (OTLP accepts application/json and application/x-protobuf). Empty means JSON.
	MediaType string
	Body      []byte
}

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
// EndpointID is required; see EndpointID in endpoints.go for its registry.
type BeginRequest struct {
	Scope       Scope
	Correlation Correlation
	Format      Format
	Operation   Operation
	EndpointID  string
	Streaming   bool
	// ProviderRetains states that the transport keeps every response for a
	// continuation whatever the request's own continuity members say, as the
	// Responses WebSocket mode keeps the responses of its connection with
	// store: false. A completed response then publishes history as a stored one.
	ProviderRetains bool
	// Continues names the response this request continues when its body
	// names none: a transport that continues implicitly, as response.append
	// on a Responses WebSocket gateway continues the session's last response.
	// A continuity member of the body takes precedence.
	Continues string
}

// BeginResult refuses admission when Exchange is nil or Fault is non-nil.
type BeginResult struct {
	Exchange *Exchange
	Fault    *Fault
}

// Begin pins the current policy, the trusted scope and, in mask mode, the
// current marker key, before the request body is read.
func (e *Engine) Begin(ctx context.Context, r BeginRequest) BeginResult {
	refuse := func(f *Fault) BeginResult { return BeginResult{Fault: f} }
	if !e.ready() || e.closed.Load() {
		return refuse(fault(CodeUnavailable, StageBegin))
	}
	if err := ctx.Err(); err != nil {
		return refuse(contextFault(StageBegin, err))
	}
	switch {
	case r.Scope.Tenant == "" || r.Scope.Client == "":
		return refuse(&Fault{Code: CodeInvalidInput, Stage: StageBegin, Reason: "tenant and client are required"})
	case !r.Format.valid():
		return refuse(&Fault{Code: CodeInvalidInput, Stage: StageBegin, Reason: "unknown format"})
	case !r.Operation.Valid():
		return refuse(&Fault{Code: CodeInvalidInput, Stage: StageBegin, Reason: "unknown operation"})
	case (r.Format == JSON || r.Format.isOTLP()) && r.Operation.restored():
		return refuse(&Fault{Code: CodeInvalidInput, Stage: StageBegin, Reason: "a json or otlp document has no answer to restore"})
	case !validEndpointID(r.EndpointID):
		return refuse(&Fault{Code: CodeInvalidInput, Stage: StageBegin, Reason: "invalid endpoint id"})
	}
	p := e.policy.Load()
	x := &Exchange{e: e, p: p, scope: r.Scope, corr: r.Correlation, format: r.Format, op: r.Operation, endpoint: r.EndpointID,
		streaming: r.Streaming, retains: r.ProviderRetains, continues: r.Continues}
	if x.corr.ExchangeID == "" {
		x.corr.ExchangeID = rand.Text()
	}
	if p.mode == MaskMode {
		km, err := e.deps.Keys.Current(ctx, r.Scope)
		if err != nil || len(km.Bytes) != 32 {
			return refuse(fault(CodeKeyUnavailable, StageBegin))
		}
		x.key, x.keyID = domain.NewSessionKey([32]byte(km.Bytes)), km.ID
	}
	x.capture = [4]capturedStage{newStage(p.capture), newStage(p.capture), newStage(p.capture), newStage(p.capture)}
	e.active.Add(1)
	return BeginResult{Exchange: x}
}

// Exchange pins a policy, scope, key and transactional replacement pairs.
// Its zero value and nil receiver refuse data operations. Do not copy an Exchange.
// All methods and its Stream share an internal mutex; callers need not prevent
// data races. State validation happens under that lock: racing duplicate Mask or
// Restore calls fail invalid_state. Finish remains idempotent. Hosts still own
// ordering (the lock cannot decide whether EOF precedes a chunk).
type Exchange struct {
	mu        sync.Mutex
	e         *Engine
	p         *Policy
	scope     Scope
	corr      Correlation
	format    Format
	op        Operation
	endpoint  string
	streaming bool
	retains   bool   // the provider keeps the response whatever the request says
	continues string // the parent the transport names when the body names none
	key       domain.SessionKey
	keyID     string

	maskCalled, masked bool
	terminal           *Fault // a terminal refusal: nothing but Finish proceeds
	action             RequestAction
	reason             string
	body               []byte
	digest             [32]byte
	turn               maskcore.Turn
	meta               requestMeta
	ancestor           *state.Snapshot // the parent to renew after an unstored continuation
	responsesJSON      bool
	proto              bool // request used binary OTLP protobuf encoding
	coverage           Coverage
	timing             Timing

	capture      [4]capturedStage // original request, protected request, received and client response
	responded    bool
	resp         response
	stream       *Stream
	finished     bool
	completion   Completion
	fingerprints map[string]ValueFingerprint
}

// Capture stage indexes.
const (
	stageOriginalRequest = iota
	stageProtectedRequest
	stageReceivedResponse
	stageClientResponse
)

// response is what the response path produced, for history and events.
type response struct {
	done        bool // Restore or Stream.Finish completed
	delivered   bool // restored output, not a pass-through or abort
	partial     bool
	completedID string
	hits        []domain.Occurrence
	truncated   bool
	confirmed   func(written int) []domain.Occurrence
}

// usable reports an exchange created by Begin.
func (x *Exchange) usable() bool { return x != nil && x.e != nil }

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
func (x *Exchange) BindBackend(ctx context.Context, backend string) BindingResult {
	if !x.usable() {
		return BindingResult{Fault: fault(CodeUnavailable, StageBind)}
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	switch {
	case x.terminal != nil:
		return BindingResult{Fault: x.terminal}
	case x.finished:
		return BindingResult{Fault: fault(CodeInvalidState, StageBind)}
	case ctx.Err() != nil:
		return BindingResult{Fault: contextFault(StageBind, ctx.Err())}
	case backend == "":
		return BindingResult{Fault: &Fault{Code: CodeInvalidInput, Stage: StageBind, Reason: "empty backend"}}
	case x.scope.Backend == backend:
		return BindingResult{Bound: true}
	case x.scope.Backend != "":
		x.terminal = fault(CodeBackendMismatch, StageBind)
		return BindingResult{Fault: x.terminal}
	case x.responded || x.maskCalled && x.meta.parent != "":
		return BindingResult{Fault: fault(CodeInvalidState, StageBind)}
	}
	x.scope.Backend = backend
	return BindingResult{Bound: true}
}

// BindAttempt records the host's execution-attempt identity once, after Begin,
// for hosts that learn it later than admission (CPA reports the attempt only
// to after-hooks). Binding the same ID again is a no-op; a different ID refuses
// with attempt_mismatch and leaves the exchange usable: a new attempt needs a
// new exchange. Events emitted before binding report AttemptID as unknown.
func (x *Exchange) BindAttempt(ctx context.Context, attempt string) BindingResult {
	if !x.usable() {
		return BindingResult{Fault: fault(CodeUnavailable, StageBind)}
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	switch {
	case x.finished:
		return BindingResult{Fault: fault(CodeInvalidState, StageBind)}
	case ctx.Err() != nil:
		return BindingResult{Fault: contextFault(StageBind, ctx.Err())}
	case attempt == "":
		return BindingResult{Fault: &Fault{Code: CodeInvalidInput, Stage: StageBind, Reason: "empty attempt"}}
	case x.corr.AttemptID == attempt:
		return BindingResult{Bound: true}
	case x.corr.AttemptID != "":
		return BindingResult{Fault: fault(CodeAttemptMismatch, StageBind)}
	}
	x.corr.AttemptID = attempt
	return BindingResult{Bound: true}
}

// Revision returns the pinned revision, or empty for an unusable exchange.
func (x *Exchange) Revision() Revision {
	if !x.usable() {
		return ""
	}
	return x.p.revision
}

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
func (x *Exchange) Mask(ctx context.Context, d Document) RequestResult {
	if !x.usable() {
		return RequestResult{Fault: fault(CodeUnavailable, StageMask)}
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.maskCalled || x.finished {
		// A repeated Mask ends the exchange: the protected body it holds is
		// no longer handed over, verified or restored.
		if !x.finished {
			x.masked, x.body = false, nil
			x.terminal = fault(CodeInvalidState, StageMask)
		}
		return RequestResult{Fault: fault(CodeInvalidState, StageMask)}
	}
	x.maskCalled = true
	start := time.Now()
	// MaskTimeout bounds the whole call, host callbacks and events included.
	if t := x.p.budget.MaskTimeout; t > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t)
		defer cancel()
	}
	if f := x.mask(ctx, d); f != nil {
		x.action, x.reason, x.body = Reject, f.Code, nil
		x.turn = maskcore.Turn{Occurrences: x.turn.Occurrences, Observed: x.turn.Observed, Shadowed: x.turn.Shadowed}
		x.emit(ctx, EventRequest, StageMask, start)
		return RequestResult{Coverage: x.coverage, Fault: f}
	}
	if err := x.emit(ctx, EventRequest, StageMask, start); err != nil {
		x.action, x.reason, x.body, x.masked = Reject, CodeAuditFailed, nil, false
		x.coverage.Complete = false
		return RequestResult{Fault: fault(CodeAuditFailed, StageMask)}
	}
	// Host callbacks ran during the event; a context they saw canceled or
	// expired refuses the request even though masking itself succeeded.
	if err := ctx.Err(); err != nil {
		x.action, x.reason, x.body, x.masked = Reject, contextFault(StageMask, err).Code, nil, false
		x.coverage.Complete = false
		return RequestResult{Fault: contextFault(StageMask, err)}
	}
	return RequestResult{Action: x.action, Body: bytes.Clone(x.body), Changed: !bytes.Equal(x.body, d.Body), Coverage: x.coverage}
}

// revisionKey separates arbitrary scope parts, including embedded NUL bytes.
func revisionKey(parts ...string) string {
	h := sha256.New()
	var size [8]byte
	for _, part := range parts {
		binary.BigEndian.PutUint64(size[:], uint64(len(part)))
		h.Write(size[:])
		h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// mask stages the request; process-cache memoization is not transactional.
func (x *Exchange) mask(ctx context.Context, d Document) *Fault {
	p := x.p
	body := d.Body
	if x.terminal != nil {
		return x.terminal
	}
	if err := ctx.Err(); err != nil {
		return contextFault(StageMask, err)
	}
	if uint64(len(body)) > p.budget.MaxBodyBytes {
		x.capture[stageOriginalRequest].measure(len(body))
		return fault(CodeBodyLimit, StageMask)
	}
	isProto, mediaOK := parseRequestMedia(x.format, d.MediaType)
	var credentials bool
	if isProto || isBinaryMedia(d.MediaType) {
		x.capture[stageOriginalRequest].measure(len(body))
	} else {
		capFormat := x.format
		if d.Format != x.format {
			capFormat = ""
		}
		credentials = x.capture[stageOriginalRequest].addRequest(capFormat, body)
	}
	switch {
	case d.Format != x.format:
		return fault(CodeFormatMismatch, StageMask)
	case d.Operation != x.op:
		return fault(CodeOperationMismatch, StageMask)
	case !mediaOK:
		return &Fault{Code: CodeInvalidInput, Stage: StageMask, Reason: "unsupported_media_type"}
	}
	x.proto = isProto
	var meta requestMeta
	if !isProto {
		var err error
		meta, err = readMeta(x.format, body)
		if err != nil {
			return &Fault{Code: CodeUnsupported, Stage: StageMask, Reason: "invalid_json"}
		}
		if p.creds == ProviderCredentialsBlock {
			if spans, ok := protocol.ProviderCredentials(domain.WireFormat(x.format), body); !ok || len(spans) > 0 {
				return fault(CodeProviderCredential, StageMask)
			}
		}
	}
	meta.keep = meta.keep || x.retains
	meta.parent = cmp.Or(meta.parent, x.continues)
	x.meta = meta
	wf := domain.WireFormat(x.format)
	// Only a restored operation checks its stream; another one passes as is.
	if (x.streaming || meta.stream) && p.mode == MaskMode && x.op.restored() {
		doc, err := protocol.PrepareRequestDocument(body)
		if err != nil {
			return &Fault{Code: CodeUnsupported, Stage: StageMask, Reason: "invalid_document"}
		}
		if supported, _ := doc.MaskedStreamSupport(wf); !supported {
			return fault(CodeUnsupportedStream, StageMask)
		}
		x.streaming = true
		x.responsesJSON = x.format == OpenAIResponses && doc.ResponsesJSONOutput()
	}
	turn := maskcore.Turn{ExchangeID: x.corr.ExchangeID, RuleVersion: string(p.revision), Key: x.key, Endpoint: x.endpoint,
		Masks: p.set.Masks, Protobuf: isProto}
	if p.mode == MaskMode && meta.parent != "" {
		if f := x.loadParent(ctx, &turn); f != nil {
			return f
		}
	}
	limits := p.work.Limits(len(body))
	budget, err := domain.NewWorkBudget(limits)
	if err != nil {
		return fault(CodeInvalidState, StageMask)
	}
	turn.Budget = budget
	cached := x.e.cache != nil && p.mode == MaskMode && x.scope.Backend != ""
	if cached {
		turn.Cache = x.e.cache
		turn.Revision = revisionKey(string(p.revision), x.scope.Tenant, x.scope.Client, x.scope.Backend, x.keyID)
	}
	engine := p.set.Engine
	var out []byte
	began := time.Now()
	if p.mode == ObserveMode {
		hits, shadowed, err := turn.Observe(ctx, engine, wf, body)
		x.timing.Mask = durationPtr(time.Since(began))
		if err != nil {
			return x.budgetFault(coreFault(StageMask, err), budget)
		}
		turn.Occurrences, turn.Shadowed = hits, shadowed
		out = body
	} else {
		out, err = turn.Mask(ctx, engine, domain.Mode(p.mode), wf, body)
		x.timing.Mask = durationPtr(time.Since(began))
		cacheTiming(&x.timing, turn.CacheUse(), cached)
		if err != nil {
			turn.DiscardCache()
			return x.budgetFault(coreFault(StageMask, err), budget)
		}
		// The process cache memoizes deterministic replacements, not exchange
		// acceptance. Publish now to release pins before observation and host I/O.
		turn.PublishCache()
	}
	x.coverage = Coverage{Complete: true, FieldsVisited: uint64(turn.Fields), Work: work(budget.Used())}
	if p.mode != ObserveMode {
		x.coverage.FieldsProtected = protectedFields(turn.Occurrences)
	}
	if observer := engine.Observer(); observer != nil {
		began := time.Now()
		observed, err := turn.ObserveRules(ctx, observer, wf, body, limits)
		x.timing.Observe = durationPtr(time.Since(began))
		switch {
		case err == nil:
			turn.Observed = observed
		case ctx.Err() != nil:
			return contextFault(StageMask, ctx.Err())
		case p.failure.ObserveStrict:
			x.turn.Occurrences, x.turn.Shadowed = turn.Occurrences, turn.Shadowed
			return &Fault{Code: CodeObserveFailed, Stage: StageMask, Reason: coreFault(StageMask, err).Code}
		default:
			x.coverage.ObserveSkipped = 1
			x.coverage.Reason = "observe_skipped: " + coreFault(StageMask, err).Code
		}
	}
	if err := ctx.Err(); err != nil {
		return contextFault(StageMask, err)
	}
	if len(out) > 0 && len(body) > 0 && &out[0] == &body[0] {
		out = bytes.Clone(out)
	}
	x.turn, x.body, x.digest, x.masked = turn, out, sha256.Sum256(out), true
	x.action = ForwardProtected
	if p.mode == ObserveMode {
		x.action = ForwardObserved
	}
	// Masking only replaces text with markers: a request located free of
	// credentials is sent free of them, and needs no second search.
	// Binary protobuf is measured only so raw binary bytes never enter text capture.
	if isProto {
		x.capture[stageProtectedRequest].measure(len(out))
	} else if credentials {
		x.capture[stageProtectedRequest].addRequest(x.format, out)
	} else {
		x.capture[stageProtectedRequest].add(out)
	}
	return nil
}

// budgetFault names the exhausted counter; the counter is not sensitive.
func (x *Exchange) budgetFault(f *Fault, b *domain.WorkBudget) *Fault {
	x.coverage.Work = work(b.Used())
	if f.Code == CodeWorkBudget {
		f.Reason = b.Failure().Counter
		x.coverage.Reason = f.Reason
	}
	return f
}

// loadParent pins the parent's pairs. A parent needs continuity, a bound
// backend and a live snapshot; anything else rejects rather than starting a
// fresh conversation that could not restore the history it continues.
func (x *Exchange) loadParent(ctx context.Context, turn *maskcore.Turn) *Fault {
	store := x.e.deps.State
	switch {
	case store == nil:
		return &Fault{Code: CodeMissingParent, Stage: StageMask, Reason: "continuity disabled"}
	case x.scope.Backend == "":
		return fault(CodeBackendRequired, StageMask)
	}
	snap, ok, err := store.Load(ctx, x.scope, x.meta.parent)
	if err != nil {
		if ctx.Err() != nil {
			return contextFault(StageMask, ctx.Err())
		}
		return fault(CodeHistory, StageMask)
	}
	if !ok {
		return fault(CodeMissingParent, StageMask)
	}
	parent, err := coreSnapshot(snap)
	if err != nil {
		return fault(CodeHistory, StageMask)
	}
	turn.Snapshot = parent
	if !x.meta.keep {
		x.ancestor = &state.Snapshot{ChainID: parent.ChainID, Pairs: parent.Pairs.Clone()}
	}
	return nil
}

func work(u domain.WorkLimits) WorkCounters {
	return WorkCounters{Candidates: uint64(u.Candidates), ScanBytes: uint64(u.ScanBytes), InputMarkers: uint64(u.Tokens),
		ItemHashBytes: uint64(u.ItemHashBytes), FieldHashBytes: uint64(u.FieldHashBytes), NewTextBytes: uint64(u.NewTextBytes),
		Occurrences: uint64(u.Occurrences), OutputBytes: uint64(u.OutputBytes)}
}

func protectedFields(hits []domain.Occurrence) uint64 {
	paths := make(map[string]struct{}, len(hits))
	for _, o := range hits {
		paths[o.Path] = struct{}{}
	}
	return uint64(len(paths))
}

// Body returns a caller-owned copy of the successful Mask result, or nil
// before success and after Finish. It confers no authority without the
// successful Mask result.
func (x *Exchange) Body() []byte {
	if !x.usable() {
		return nil
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if !x.masked {
		return nil
	}
	return bytes.Clone(x.body)
}

// Digest returns SHA-256 of exactly Body, or all zeros before successful Mask.
// The host compares format/operation/scope/ownership separately. A digest alone
// never authorizes forwarding, including an all-zero digest.
func (x *Exchange) Digest() [32]byte {
	if !x.usable() {
		return [32]byte{}
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if !x.masked {
		return [32]byte{}
	}
	return x.digest
}

// VerificationResult verifies protected/observed payload handoff, not permission
// to bypass admission. Scope, backend binding and executor ownership remain host duties.
type VerificationResult struct {
	Verified bool
	Fault    *Fault
}

// Verify checks the successful Mask output's format, operation and SHA-256 digest
// (constant-time digest comparison). It never remasks and refuses before success.
func (x *Exchange) Verify(ctx context.Context, d Document) VerificationResult {
	if !x.usable() {
		return VerificationResult{Fault: fault(CodeUnavailable, StageVerify)}
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	switch {
	case x.terminal != nil:
		return VerificationResult{Fault: x.terminal}
	case !x.masked || x.finished:
		return VerificationResult{Fault: fault(CodeInvalidState, StageVerify)}
	case ctx.Err() != nil:
		return VerificationResult{Fault: contextFault(StageVerify, ctx.Err())}
	case d.Format != x.format:
		return VerificationResult{Fault: fault(CodeFormatMismatch, StageVerify)}
	case d.Operation != x.op:
		return VerificationResult{Fault: fault(CodeOperationMismatch, StageVerify)}
	}
	if isProto, mediaOK := parseRequestMedia(x.format, d.MediaType); !mediaOK || isProto != x.proto {
		return VerificationResult{Fault: &Fault{Code: CodeInvalidInput, Stage: StageVerify, Reason: "media_type_mismatch"}}
	}
	digest := sha256.Sum256(d.Body)
	if subtle.ConstantTimeCompare(digest[:], x.digest[:]) != 1 {
		return VerificationResult{Fault: fault(CodeDigestMismatch, StageVerify)}
	}
	return VerificationResult{Verified: true}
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

// media classifies a response media type.
type media uint8

const (
	mediaOther media = iota
	mediaJSON
	mediaSSE
)

func parseRequestMedia(format Format, mediaType string) (isProto bool, ok bool) {
	if mediaType == "" {
		return false, true
	}
	typ, _, err := mime.ParseMediaType(mediaType)
	if err != nil {
		return false, false
	}
	switch {
	case typ == "application/json" || strings.HasSuffix(typ, "+json"):
		return false, true
	case typ == "application/x-protobuf":
		return true, format.isOTLP()
	default:
		return false, false
	}
}

func isBinaryMedia(mediaType string) bool {
	if mediaType == "" {
		return false
	}
	typ, _, err := mime.ParseMediaType(mediaType)
	if err != nil {
		return false
	}
	return typ == "application/x-protobuf" || typ == "application/grpc" || typ == "application/grpc+proto"
}

func mediaOf(t string) media {
	typ, _, err := mime.ParseMediaType(t)
	switch {
	case err != nil:
		return mediaOther
	case typ == "application/json" || strings.HasSuffix(typ, "+json"):
		return mediaJSON
	case typ == "text/event-stream":
		return mediaSSE
	}
	return mediaOther
}

// responseShape is shared by buffered and streaming response admission.
type responseShape uint8

const (
	passResponse responseShape = iota
	jsonResponse
	sseResponse
	pendingResponse
)

// classifyResponse admits JSON/SSE media, then honors explicit framing. Auto
// sniffs the same prefix in both paths; only an empty clean EOF uses media as
// a hint. A partial initial BOM is held without counting as progress.
func classifyResponse(info ResponseInfo, prefix []byte, eof bool) responseShape {
	kind := mediaOf(info.MediaType)
	if info.StatusCode < 200 || info.StatusCode > 299 || kind == mediaOther {
		return passResponse
	}
	switch info.Framing {
	case RawSSE:
		return sseResponse
	case JSONDocument:
		return jsonResponse
	}
	bom := []byte("\xef\xbb\xbf")
	if len(prefix) > 0 && len(prefix) < len(bom) && bytes.HasPrefix(bom, prefix) {
		if !eof {
			return pendingResponse
		}
		return passResponse
	}
	trimmed := bytes.TrimLeft(bytes.TrimPrefix(prefix, bom), " \t\r\n")
	if len(trimmed) == 0 {
		if !eof {
			return pendingResponse
		}
		if kind == mediaSSE {
			return sseResponse
		}
		return jsonResponse
	}
	switch c := trimmed[0]; {
	case c == '{' || c == '[':
		return jsonResponse
	case c == ':' || c >= 'a' && c <= 'z':
		return sseResponse
	default:
		return passResponse
	}
}

// respond validates the response metadata and claims the response path.
func (x *Exchange) respond(ctx context.Context, info ResponseInfo, stage string) *Fault {
	switch {
	case x.terminal != nil:
		return x.terminal
	case !x.masked || x.responded || x.finished:
		return fault(CodeInvalidState, stage)
	case ctx.Err() != nil:
		return contextFault(stage, ctx.Err())
	case info.Format != x.format:
		return fault(CodeFormatMismatch, stage)
	case info.StatusCode < 100 || info.StatusCode > 599:
		return &Fault{Code: CodeInvalidInput, Stage: stage, Reason: "invalid status code"}
	case info.Framing < Auto || info.Framing > JSONDocument:
		return fault(CodeInvalidFraming, stage)
	}
	x.responded = true
	return nil
}

// restores reports whether a response is restored at all: masked generation
// in mask mode. Other responses carry no markers this exchange issued.
func (x *Exchange) restores() bool { return x.p.mode == MaskMode && x.op.restored() }

// Restore processes one buffered response after a successful Mask, exclusively
// of StartStream. Non-2xx or media types outside JSON/SSE pass upstream unchanged without
// restoration. Recoverable parse/restore failure also returns PassUpstream with a
// diagnostic Fault. Invalid lifecycle/identity, cancellation and required-audit
// failures Abort without bytes. Invalid/missing status or framing
// refuses; the host must supply actual response metadata, never infer another body.
// Explicit framing selects JSON or SSE after media admission. Auto sniffs the
// first significant byte, just like StartStream; buffered SSE is a complete stream.
// Responses of count_tokens, embed and store, redact and observe exchanges
// carry nothing to restore and are delivered unchanged.
func (x *Exchange) Restore(ctx context.Context, info ResponseInfo, body []byte) ResponseResult {
	if !x.usable() {
		return ResponseResult{Fault: fault(CodeUnavailable, StageRestore)}
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if f := x.respond(ctx, info, StageRestore); f != nil {
		return ResponseResult{Fault: f}
	}
	binaryResp := isBinaryMedia(info.MediaType)
	if binaryResp {
		x.capture[stageReceivedResponse].measure(len(body))
	} else {
		x.capture[stageReceivedResponse].add(body)
	}
	res := x.restore(ctx, info, body)
	if res.Action == Abort {
		x.resp = response{done: true}
		return res
	}
	if binaryResp {
		x.capture[stageClientResponse].measure(len(res.Body))
	} else {
		x.capture[stageClientResponse].add(res.Body)
	}
	if err := x.emit(ctx, EventResponse, StageRestore, time.Time{}); err != nil {
		x.resp.delivered = false
		return ResponseResult{Fault: fault(CodeAuditFailed, StageRestore)}
	}
	res.Coverage = x.coverage
	return res
}

func (x *Exchange) restore(ctx context.Context, info ResponseInfo, body []byte) ResponseResult {
	pass := func(f *Fault) ResponseResult {
		x.resp = response{done: true, partial: true}
		return ResponseResult{Action: PassUpstream, Body: bytes.Clone(body), Partial: true, Fault: f}
	}
	shape := classifyResponse(info, nil, false)
	switch {
	case info.StatusCode < 200 || info.StatusCode > 299:
		return pass(nil)
	case !x.restores():
		x.resp = response{done: true, delivered: true}
		return ResponseResult{Action: Deliver, Body: bytes.Clone(body)}
	case shape == passResponse:
		return pass(nil)
	case uint64(len(body)) > x.p.budget.MaxBodyBytes:
		return pass(fault(CodeBodyLimit, StageRestore))
	}
	switch classifyResponse(info, body, true) {
	case passResponse:
		return pass(nil)
	case sseResponse:
		return x.restoreStream(ctx, body)
	}
	// Like a bare stream block, whitespace carries no JSON event to restore.
	if len(body) > 0 && len(bytes.TrimSpace(body)) == 0 {
		x.resp = response{done: true, delivered: true}
		return ResponseResult{Action: Deliver, Body: bytes.Clone(body)}
	}
	out, hits, err := protocol.DemaskObserved(ctx, body, domain.WireFormat(x.format), &x.turn)
	if err != nil {
		if ctx.Err() != nil {
			return ResponseResult{Fault: contextFault(StageRestore, ctx.Err())}
		}
		return pass(fault(CodeRestoreFailed, StageRestore))
	}
	x.resp = response{done: true, delivered: true, hits: hits, completedID: x.completedID(body)}
	x.resp.confirmed = func(written int) []domain.Occurrence {
		var out []domain.Occurrence
		for _, h := range hits {
			if int(h.Result.End) <= written {
				out = append(out, h)
			}
		}
		return out
	}
	return ResponseResult{Action: Deliver, Body: bytes.Clone(out), Changed: !bytes.Equal(out, body)}
}

// restoreStream restores a complete buffered SSE body with the stream path.
func (x *Exchange) restoreStream(ctx context.Context, body []byte) ResponseResult {
	ws := x.wireStream(ctx, false)
	ws.Feed(ctx, body)
	ws.End(ctx, io.EOF)
	out := bytes.Join(ws.Take(), nil)
	if ctx.Err() != nil {
		return ResponseResult{Fault: contextFault(StageRestore, ctx.Err())}
	}
	if ws.PassThrough() {
		// Nothing was handed to the host yet: the whole body passes as is.
		x.resp = response{done: true, partial: true}
		return ResponseResult{Action: PassUpstream, Body: bytes.Clone(body), Partial: true, Fault: fault(CodeRestoreFailed, StageRestore)}
	}
	x.resp = response{done: true, delivered: true, hits: ws.Restored(), truncated: ws.Truncated(), completedID: ws.CompletedID(),
		confirmed: func(written int) []domain.Occurrence { return ws.ConfirmedThrough(written) }}
	return ResponseResult{Action: Deliver, Body: out, Changed: !bytes.Equal(out, body)}
}

func (x *Exchange) wireStream(ctx context.Context, bare bool) *protocol.WireStream {
	b := x.p.budget
	return protocol.NewPushStream(ctx, domain.WireFormat(x.format), &x.turn, protocol.StreamOptions{
		MaxPendingBytes: int(b.MaxPendingStreamBytes), MaxPendingFrames: int(b.MaxPendingFrames), Bare: bare, JSONOutput: x.responsesJSON})
}

// completedID names a completed buffered response a continuation may
// reference, when this exchange keeps or renews history at all.
func (x *Exchange) completedID(body []byte) string {
	if !x.meta.keep && x.ancestor == nil {
		return ""
	}
	var m struct {
		ID, Status string
		Stop       string `json:"stop_reason"`
	}
	if json.Unmarshal(body, &m) != nil {
		return ""
	}
	if x.format == OpenAIResponses && m.Status == "completed" || x.format == Claude && m.Stop != "" && m.Stop != "refusal" {
		return m.ID
	}
	return ""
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
	// ResponseID names the response whose history Finish published, so a
	// later request may continue it; empty when nothing was published.
	ResponseID string
	// Completed names the response the provider completed in this exchange
	// as the engine read it, published or not. A transport whose provider
	// keeps every response (BeginRequest.ProviderRetains) continues it next:
	// naming it as Continues lets the engine refuse a continuation it holds
	// no history for (no credential, failed delivery) instead of starting a
	// fresh conversation.
	Completed string
}

// Finish is idempotent and publishes history only for an eligible, successfully
// processed and delivered response. Failed/canceled delivery cannot publish child
// secrets. It never emits stream bytes and must follow Stream.Finish if started;
// a stream still open is closed without output and cannot publish. Finish
// releases the pairs and the protected body; the first result is repeated.
func (x *Exchange) Finish(ctx context.Context, d Delivery) Completion {
	if !x.usable() {
		return Completion{Fault: fault(CodeUnavailable, StageFinish)}
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.finished {
		return x.completion
	}
	x.finished = true
	defer x.e.active.Add(-1)
	if s := x.stream; s != nil && !s.finished {
		s.abort(fault(CodeClientCanceled, StageStream))
	}
	c := Completion{Done: true}
	if d.Outcome > DeliveryCanceled {
		c = Completion{Fault: &Fault{Code: CodeInvalidInput, Stage: StageFinish, Reason: "unknown delivery outcome"}}
	} else if id, f := x.publish(ctx, d); f != nil {
		c = Completion{Fault: f}
	} else {
		c.ResponseID = id
	}
	if err := x.emitFinish(ctx, d); err != nil && c.Fault == nil {
		c = Completion{Fault: fault(CodeAuditFailed, StageFinish)}
	}
	c.Completed = x.resp.completedID
	x.completion = c
	x.turn, x.body, x.ancestor, x.fingerprints = maskcore.Turn{}, nil, nil, nil
	x.resp.hits, x.resp.confirmed = nil, nil
	x.capture = [4]capturedStage{}
	x.masked = false
	if x.stream != nil {
		x.stream.ws, x.stream.undecided = nil, nil
	}
	return c
}

// publish stores or renews history for a delivered, complete response and
// returns the ID it published under.
func (x *Exchange) publish(ctx context.Context, d Delivery) (string, *Fault) {
	r := x.resp
	store := x.e.deps.State
	if d.Outcome != DeliverySucceeded || !r.delivered || r.partial || r.completedID == "" || x.terminal != nil ||
		store == nil || x.scope.Backend == "" || x.p.mode != MaskMode {
		return "", nil
	}
	var err error
	switch {
	case x.meta.keep:
		err = store.Publish(ctx, x.scope, r.completedID, publicSnapshot(x.turn.Snapshot))
	case x.ancestor != nil:
		err = store.Renew(ctx, x.scope, x.meta.parent, r.completedID, publicSnapshot(*x.ancestor))
	default:
		return "", nil
	}
	if err != nil {
		if ctx.Err() != nil {
			return "", contextFault(StageFinish, ctx.Err())
		}
		return "", fault(CodeHistory, StageFinish)
	}
	return r.completedID, nil
}

// emit builds a cumulative event and hands it to the sink. Findings are
// fingerprinted and filtered by the capture policy before the handoff. A sink
// error matters only when audit is required.
func (x *Exchange) emit(ctx context.Context, kind, stage string, maskStart time.Time) error {
	sink := x.e.deps.Events
	if sink == nil {
		if !maskStart.IsZero() {
			x.timing.Processing = durationPtr(time.Since(maskStart))
		}
		return nil
	}
	ev := x.event(ctx, kind, stage, x.resp.hits, false, Delivery{})
	if !maskStart.IsZero() {
		x.timing.Processing = durationPtr(time.Since(maskStart))
		ev.Timing = cloneTiming(x.timing)
	}
	return x.send(ctx, sink, ev)
}

func (x *Exchange) emitFinish(ctx context.Context, d Delivery) error {
	sink := x.e.deps.Events
	if sink == nil {
		return nil
	}
	hits, known := x.resp.hits, d.WrittenBytesKnown && d.WrittenBytes <= uint64(maxInt)
	if known && x.resp.confirmed != nil {
		hits = x.resp.confirmed(int(d.WrittenBytes))
	}
	ev := x.event(ctx, EventFinish, StageFinish, hits, known, d)
	return x.send(ctx, sink, ev)
}

const maxInt = int(^uint(0) >> 1)

func (x *Exchange) send(ctx context.Context, sink EventSink, ev Event) error {
	err := sink.Emit(ctx, ev)
	if x.p.failure.AuditRequired {
		return err
	}
	return nil
}

// event snapshots the exchange. Response hits are those to report: every
// restoration, or only the confirmed ones when delivery was measured.
func (x *Exchange) event(ctx context.Context, kind, stage string, responseHits []domain.Occurrence, confirmed bool, d Delivery) Event {
	p := x.p
	cp := p.capture
	values := cp.Mode == CaptureOriginals && cp.IncludeFindingValues
	ev := Event{Schema: EventSchema, InstanceID: x.e.instance, Correlation: x.corr, Revision: p.revision, Mode: p.mode,
		RequestAction: x.action, At: x.e.deps.Clock(), Kind: kind, Stage: stage, Reason: x.reason, Coverage: x.coverage,
		Timing: cloneTiming(x.timing), RequestFindings: uint64(len(x.turn.Occurrences)), ObservedFindings: uint64(len(x.turn.Observed)),
		ResponseFindings: uint64(len(x.resp.hits)), Delivery: d, Partial: x.resp.partial}
	if confirmed {
		ev.ConfirmationKnown, ev.ConfirmedThrough = true, d.WrittenBytes
	}
	limit := cp.MaxFindings
	truncated := x.resp.truncated
	for _, group := range [][]domain.Occurrence{x.turn.Occurrences, x.turn.Observed, responseHits} {
		for _, o := range group {
			if uint64(len(ev.Findings)) >= limit {
				truncated = true
				break
			}
			f := finding(o, p.revision, values)
			if p.mode == ObserveMode && o.Direction == "request" && !o.Observed {
				// The forwarded body is the input: a proposed replacement
				// has no place in it, so its output span is the source.
				f.Output = f.Source
			}
			x.fingerprint(ctx, &f, o)
			ev.Findings = append(ev.Findings, f)
		}
	}
	for _, s := range x.turn.Shadowed {
		if uint64(len(ev.Shadowed)) >= limit {
			ev.ShadowedTruncated = true
			break
		}
		ev.Shadowed = append(ev.Shadowed, Shadowed{Rule: string(s.Rule), By: string(s.By), Count: uint64(s.Count)})
	}
	if len(x.turn.Shadowed) >= maskcore.ShadowedLimit {
		ev.ShadowedTruncated = true
	}
	c := &Capture{OriginalsOmitted: cp.Mode != CaptureOriginals, FindingsTruncated: truncated}
	check := func(body []byte) bool {
		found, err := maskcore.Reveals(ctx, p.set.Engine, body, &x.turn, int(min(cp.MaxBodyBytes, uint64(maxInt/2)))*2, p.work.Limits(len(body)))
		return err == nil && !found
	}
	for i, dst := range []*CapturedBody{&c.OriginalRequest, &c.ProtectedRequest, &c.ReceivedResponse, &c.ClientResponse} {
		var omitted bool
		*dst, omitted = x.capture[i].captured(cp, check)
		c.BodiesOmitted = c.BodiesOmitted || omitted
	}
	ev.Capture = c
	return ev
}

// fingerprint asks the host for a keyed fingerprint while the original is
// still at hand. Results are kept per finding so later events reuse them.
func (x *Exchange) fingerprint(ctx context.Context, f *Finding, o domain.Occurrence) {
	fp := x.e.deps.Fingerprinter
	if fp == nil || o.Original.Reveal() == "" {
		return
	}
	key := f.Direction + "/" + f.ID
	v, ok := x.fingerprints[key]
	if !ok {
		got, err := fp.Fingerprint(ctx, FingerprintRequest{Scope: x.scope, Original: o.Original.Reveal()})
		if err == nil && got.Value != "" && got.KeyID != "" {
			v = got
		}
		if x.fingerprints == nil {
			x.fingerprints = make(map[string]ValueFingerprint)
		}
		x.fingerprints[key] = v
	}
	if v.Value != "" {
		f.Fingerprint, f.FingerprintKeyID, f.FingerprintKnown = v.Value, v.KeyID, true
	}
}
