package guard

import (
	"context"
	"log/slog"
	"time"

	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine"
	"llm-guard/internal/config"
)

// generation is one published rule snapshot of control and the engine policy
// compiled from it with the proxy settings. The snapshot keeps the endpoint
// table and the rule sources the journal shows for the policy revision.
type generation struct {
	snap     *rulesmgr.Snapshot
	policy   *engine.Policy
	sources  map[string]string
	compiled time.Time
}

// compile builds the engine policy of a control snapshot: its rule layers
// with the mode, style, budget and capture of this proxy.
func (a *Addon) compile(snap *rulesmgr.Snapshot) (*generation, error) {
	spec := snap.Spec()
	spec.Mode = engine.Mode(a.cfg.Mode)
	spec.Style = engine.Style{Aliases: a.cfg.MaskStyle == config.MaskStyleEnhanced, AliasDomain: a.cfg.MaskDomain}
	spec.Budget = a.cfg.Budget()
	spec.Capture = a.capture
	spec.ProviderCredentials = engine.CredentialPolicy(a.cfg.ProviderCredentials)
	p, err := engine.Compile(context.Background(), spec)
	if err != nil {
		return nil, err
	}
	sources := make(map[string]string, len(snap.RuleYAML))
	for id, src := range snap.RuleYAML {
		sources[string(id)] = src
	}
	return &generation{snap: snap, policy: p, sources: sources, compiled: time.Now()}, nil
}

// reload follows control: every published snapshot becomes the policy of
// exchanges begun from now on; exchanges already begun keep theirs.
func (a *Addon) reload(c rulesmgr.Change) error {
	gen, err := a.compile(c.Next)
	if err == nil {
		a.mu.Lock()
		if err = a.engine.Reload(context.Background(), gen.policy); err == nil {
			a.gen = gen
		}
		a.mu.Unlock()
	}
	if err != nil {
		slog.Error("rules not applied to the proxy; it keeps the previous policy", "revision", c.Next.Revision, "error", err)
	}
	return err
}

func (a *Addon) current() *generation {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.gen
}

// RuleCosts is the sampled scanning cost of each rule of the running policy
// since it was compiled, for the console.
func (a *Addon) RuleCosts() rulesmgr.Costs {
	gen := a.current()
	c := gen.policy.Costs()
	out := rulesmgr.Costs{Since: gen.compiled, SampleRate: c.SampleRate, Calls: c.Calls, ObserveCalls: c.ObserveCalls, Rules: []rulesmgr.RuleCost{}}
	for _, r := range c.Rules {
		mode := "enforce"
		if r.Observe {
			mode = "observe"
		}
		out.Rules = append(out.Rules, rulesmgr.RuleCost{Rule: r.Rule, Mode: mode, Scans: r.Scans, NS: r.NS, Candidates: r.Candidates})
	}
	return out
}
