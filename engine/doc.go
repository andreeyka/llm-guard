// Package engine defines the host-independent masking engine contract.
//
// This revision is a compilable contract, not a working masking engine. All
// operations fail closed with Fault code "not_implemented". Zero values never
// authorize forwarding or delivery. No constructor returns a usable object yet.
//
// Lifecycle: Compile creates an immutable Policy; New owns caches and dependencies.
// Begin pins a policy before the host reads the request body. Call Mask exactly
// once, then Restore or StartStream followed by Push and Stream.Finish. Finally
// call Exchange.Finish with the actual host delivery outcome, including failures.
// Reload affects only future exchanges. Stream.Finish may produce multiple final
// frames; Exchange.Finish only records completion and publishes eligible history.
// Both Finish methods are idempotent; repeating them must not duplicate effects
// or emit bytes again. Calls after terminal completion fail closed.
//
// Engine is safe for concurrent use. An Exchange and its Stream form one sequential
// state machine: the host serializes all calls, including cancellation and Finish.
// Stores, key providers and event sinks must be safe for concurrent calls. Inputs
// are borrowed only for the duration of a call; retained and returned buffers are
// independently owned. A host must not mutate a buffer during a call.
//
// The host supplies trusted scope (including credential identity in Backend),
// exact payload format and operation, decompressed bounded input, contexts with
// deadlines, and transport framing. It forwards only ForwardProtected and emits
// only Deliver. Hold means emit nothing and continue; Abort means terminate the
// response without synthesizing success. Unknown actions are refusals. A Fault
// always prohibits using the accompanying body or frames. Unsupported formats,
// incomplete coverage, parse errors, exhausted budgets and missing continuation
// state cannot authorize an original request. Fail-open belongs to a host adapter.
//
// Across before-hook and executor calls the host transfers the same Exchange,
// compares Body/Digest, format, operation, scope and execution identity against
// the actual payload, and does not call Mask again. The digest is an integrity
// check, not authentication or a substitute for trusted routing/ownership.
//
// Cancellation is cooperative via context, not a promise of regexp preemption.
// On cancellation or upstream failure the host still performs bounded cleanup,
// closes the upstream stream, and reports delivery. Events describe processing,
// not proof of bytes written to a socket. The host owns routing, HTTP status,
// retries, credentials, plugin availability guarantees, authorization and journal
// retention. Rules and named registries determine sensitivity, never host cases.
package engine
