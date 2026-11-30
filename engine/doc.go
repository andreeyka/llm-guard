// Package engine is the host-independent masking engine: it finds secrets and
// personal data in AI provider requests with YAML rules and named registries,
// replaces them with markers or aliases, and restores them in buffered and
// streamed responses. docs/engine/contract.md is the normative contract.
//
// Compile creates immutable Policy; New owns caches. Begin pins policy before
// body reading; Mask runs exactly once. Restore or StartStream/Push/Stream.Finish
// processes the response; Exchange.Finish records actual delivery. Reload affects
// only new exchanges. Finish is idempotent and never repeats output or persistence.
//
// Engine is concurrent-safe. Exchange and its Stream share an internal mutex and
// validate state under lock; duplicate operations refuse invalid_state. Hosts
// still order chunks and terminal events, but cross-goroutine cleanup cannot race
// internal state. Do not copy Exchange/Stream. Dependencies are concurrency-safe.
// Borrowed input is immutable during a call; retained/returned data is detached.
//
// Host forwards ForwardProtected only with Complete coverage and nil Fault.
// ForwardObserved is allowed only for explicitly selected ObserveMode; it means
// inspected, not protected, and never bypasses a failure. Reject=0 and unknown
// request actions refuse. Response Abort=0 stops delivery; Hold emits nothing;
// Deliver emits returned output with nil Fault. PassUpstream alone permits an
// optional diagnostic Fault: emit exactly its returned upstream bytes, mark
// partial, and never substitute the host's own buffers or duplicate an emitted
// prefix. Partial/pass-through responses cannot publish child history. Request
// fail-open is outside the engine.
//
// Tenant/Client are trusted at Begin. Backend includes actual provider, format and
// credential identity; it may be bound later with BindBackend for a parentless
// request. AttemptID may likewise be bound once later with BindAttempt. Parent-ID requests require a known Backend before Mask/history load.
// Rebinding a different backend refuses, including credential failover retries.
// If the host cannot attest credentials, it must disable continuity/persistence.
// Engine API alone cannot establish which credential a host eventually selected.
//
// Between before-hook and executor the host transfers the same Exchange and uses
// Verify on actual payload, plus trusted scope/backend and execution ownership.
// Verify checks format/operation/digest and never calls Mask again. Digest is not
// authentication. Host supplies bounded decompressed input, actual response media
// type/status/framing, contexts and deadlines, and handles transport closure.
// Auto framing is explicit; omitted framing refuses. EndpointID names the
// endpoint in the namespace of rule scopes (see Endpoints, DefaultEndpoint).
// DefaultBudget is the single source of calibrated budget defaults.
//
// Cancellation is cooperative, not regexp preemption. Client cancellation aborts
// output but still requires bounded cleanup. WrittenBytes, when mapped to engine
// output coordinates, filters delivered findings; unknown delivery stays unknown.
// Host owns routing, retries, credentials, plugin availability, access to captured
// originals, journal fingerprint keys/retention and transport outcomes. Rules and
// named registries determine sensitivity, never host-specific secret heuristics.
package engine
