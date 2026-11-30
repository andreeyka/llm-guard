package engine

import "github.com/andreeyka/llm-guard/engine/internal/detect"

// RuleCost is the sampled scanning cost of one rule. Observe marks a rule in
// observe mode: those run in their own pass.
type RuleCost struct {
	Rule                  string
	Observe               bool
	Scans, NS, Candidates int64
}

// RuleCosts reports what the rules of a policy cost since it was compiled.
// One detection call in SampleRate is timed per rule; Calls and ObserveCalls
// count every call of the enforcing and the observe pass. Costs carry rule IDs
// and measurements only, never payload.
type RuleCosts struct {
	SampleRate          int
	Calls, ObserveCalls int64
	Rules               []RuleCost
}

// Costs returns the sampled rule costs of the policy, or zero for an unusable
// policy. Every exchange pinned to the policy contributes, whichever engine
// runs it.
func (p *Policy) Costs() RuleCosts {
	if !p.usable() {
		return RuleCosts{}
	}
	out := RuleCosts{SampleRate: detect.CostSample}
	calls, costs := p.set.Engine.Costs()
	out.Calls = calls
	for _, c := range costs {
		out.Rules = append(out.Rules, RuleCost{Rule: string(c.Rule), Scans: c.Scans, NS: c.NS, Candidates: c.Candidates})
	}
	out.ObserveCalls, costs = p.set.Engine.Observer().Costs()
	for _, c := range costs {
		out.Rules = append(out.Rules, RuleCost{Rule: string(c.Rule), Observe: true, Scans: c.Scans, NS: c.NS, Candidates: c.Candidates})
	}
	return out
}
