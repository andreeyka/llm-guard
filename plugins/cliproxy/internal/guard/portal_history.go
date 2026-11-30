package guard

import (
	"context"
	"github.com/andreeyka/llm-guard/console/rulehistory"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"log/slog"
	"time"
)

// The history follows the engine control loop, including offline expiry and
// file reloads; remounting a portal never adds duplicate subscriptions.
func (r *realEngine) recordRules(c rulesmgr.Change) {
	state := make(map[string]string, len(c.Next.RuleYAML))
	for id, yaml := range c.Next.RuleYAML {
		state[string(id)] = yaml
	}
	deadlines := make(map[string]time.Time, len(c.Next.Expires))
	for id, deadline := range c.Next.Expires {
		deadlines[string(id)] = deadline
	}
	if c.Failure != nil {
		slog.Error("rule publication rejected", "code", "policy_not_applied", "audit_id", c.ID, "principal", c.Principal)
	}
	details := rulehistory.Attribution{Failed: c.Failure != nil, BundleBefore: c.BundleBefore, BundleAfter: c.BundleAfter, Actor: c.Actor, Principal: c.Principal, AuditID: c.ID, Operation: c.Operation, Reason: c.Reason, Remote: c.Remote, Expires: deadlines, ExceptionsYAML: c.Next.ExceptionsYAML}
	if _, err := r.ruleHistory.Record(context.Background(), time.Now(), string(c.Trigger), state, details); err != nil {
		r.report("rule_history_failed")
		slog.Error("rule history not recorded", "code", "rule_history_failed")
	}
}
