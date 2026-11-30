package engine_test

import "testing"

// TestConformance is the implementation acceptance table for S9. These are
// intentionally skipped specifications, not evidence of working protection.
func TestConformance(t *testing.T) {
	cases := []struct{ name, requirement string }{
		{"marker_split_every_byte", "Restore each marker split at every byte, including SSE, JSON escapes and UTF-8"},
		{"stream_lane_isolation", "Keep choice/tool lanes separate even with identical marker prefixes"},
		{"request_budget_refusal", "All budget failures reject and upstream receives zero bytes"},
		{"scaling_saturation", "Scale only candidates/scan with ceil KiB and saturating arithmetic plus hard caps"},
		{"measured_fast_matcher", "Fast-path verifier scans are charged; no accounting mode switch"},
		{"cached_work_charges", "Cache hits charge actual hashing/output and replay logical work"},
		{"hold_then_finish", "Hold differs from Abort; clean Finish flushes zero to many frames"},
		{"finish_incomplete_marker", "Incomplete marker at EOF aborts without a held original suffix"},
		{"finish_idempotent", "Repeated Finish neither emits duplicate bytes nor publishes/renews twice"},
		{"final_payload_before_eof", "Push payload accompanying Done before Finish"},
		{"upstream_failure", "Abort held output, close transport, and do not publish child history"},
		{"second_mask_forbidden", "Reject any second Mask, including after failed first attempt"},
		{"body_digest_handoff", "Body is detached; digest is SHA-256 of protected bytes; executor never remasks"},
		{"format_mismatch", "Reject declared/request/body mismatch and abort unsupported response formats"},
		{"operation_mismatch", "Reject unsupported operations and mismatched Document.Operation"},
		{"auto_framing", "Auto handles bare JSON and raw SSE, bounds buffering and refuses ambiguity"},
		{"pending_limits", "Bound total pending bytes and frames across all stream lanes"},
		{"scope_isolation", "Equal response IDs in different tenant/client/backend credential scopes never share pairs"},
		{"missing_parent", "A parent ID with unavailable/missing history rejects rather than silently starting fresh"},
		{"publish_identical", "Identical mappings are no-op without TTL renewal; conflicts fail atomically"},
		{"snapshot_ownership", "Load/Publish detach mutable slices; preserve alias groups and first provenance"},
		{"renew_unstored_child", "Renew only original parent after expiry; no child secrets; duplicate child ID is no-op"},
		{"policy_pinning", "Reload affects later Begin only, including mode/style/budget/capture"},
		{"coverage_unknown_fields", "Unknown potentially model-visible fields never get false Complete"},
		{"observe_best_effort", "Observe exhaustion is counted without discarding completed masking"},
		{"context_deadline", "Canceled/deadline contexts refuse at checkpoints and cleanup stays bounded"},
		{"idle_deadline", "Keep-alives do not extend stream idle timeout without useful progress"},
		{"capture_before_queue", "Filter and cap all four bodies and finding values before asynchronous handoff"},
		{"audit_required", "Durable sink failure aborts/rejects and is not reported as successful delivery"},
		{"evaluate_replay", "Compare two compiled policies over identical contextual fields"},
		{"evaluate_examples", "Evaluate positive/negative examples without recompiling the full catalog"},
		{"evaluate_draft", "Compare current and draft/alone rules over corpus without changing live policy"},
		{"evaluate_private_copy", "Scan all member names/values including metadata, exempt issued aliases; faults are not clean"},
		{"evaluate_editor", "Validate/expand patterns and expose named template/macro metadata"},
		{"evaluate_no_side_effects", "No portal operation publishes/renews history or leaks uncaptured values"},
		{"zero_and_unknown_actions", "Host refuses zero/unknown actions and any fault without forwarding input"},
		{"concurrent_engine", "Concurrent Begin/Reload/Status/Close is race-free; exchanges remain serialized"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Log(tc.requirement)
			t.Skip("not implemented")
		})
	}
}
