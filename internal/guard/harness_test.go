package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/andreeyka/llm-guard/console/endpoints"
	"github.com/andreeyka/llm-guard/console/policyctl"
	"github.com/andreeyka/llm-guard/console/policyctl/policyctltest"
	"github.com/andreeyka/llm-guard/console/policystore"
	"github.com/andreeyka/llm-guard/console/ruleset"
	"github.com/andreeyka/llm-guard/engine"
	"llm-guard/internal/config"
)

// testRules is what an addon of the tests is built from: an endpoint table
// and rule documents added to the reference catalog as one more rule-set.
type testRules struct {
	t       testing.TB
	catalog *endpoints.Catalog
	rules   []json.RawMessage
	ctl     *policyctl.Controller // set once an addon runs on it
}

var (
	builtinOnce sync.Once
	builtinSubs []ruleset.Subscription
	builtinErr  error
	extraSeq    atomic.Int64
)

// referenceRuleSets converts the engine's reference catalog once per test
// binary into unsigned local rule-sets.
func referenceRuleSets(t testing.TB) []ruleset.Subscription {
	t.Helper()
	builtinOnce.Do(func() {
		dir, err := os.MkdirTemp("", "guard-rulesets-")
		if err != nil {
			builtinErr = err
			return
		}
		builtinSubs, builtinErr = policyctltest.WriteBuiltin(dir)
	})
	if builtinErr != nil {
		t.Fatal(builtinErr)
	}
	return append([]ruleset.Subscription(nil), builtinSubs...)
}

// fixtureRules is the built-in endpoint table and the reference catalog.
func fixtureRules(t testing.TB) *testRules {
	t.Helper()
	c, err := endpoints.Load(endpoints.Builtin, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &testRules{t: t, catalog: c}
}

// withEndpoints adds the endpoint files of dir to the built-in table.
func withEndpoints(t testing.TB, dir string) (*testRules, error) {
	t.Helper()
	c, err := endpoints.Load(endpoints.Builtin, os.DirFS(dir))
	if err != nil {
		return nil, err
	}
	return &testRules{t: t, catalog: c}, nil
}

// SaveRule adds one rule (YAML or JSON). On a running addon it is
// subscribed at once as a new rule-set, a later layer than the others.
func (r *testRules) SaveRule(source []byte, _ string) (string, error) {
	var v map[string]any
	if err := yaml.Unmarshal(source, &v); err != nil {
		return "", err
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	if r.ctl == nil {
		r.rules = append(r.rules, raw)
		return fmt.Sprint(v["id"]), nil
	}
	sub, err := r.ruleSet([]json.RawMessage{raw})
	if err != nil {
		return "", err
	}
	_, err = r.ctl.UpsertRuleSet(context.Background(), policyctl.Change{Actor: "L:test", ExpectedRevision: r.ctl.Current().Revision}, sub)
	return fmt.Sprint(v["id"]), err
}

// ruleSet writes rules as a new local rule-set.
func (r *testRules) ruleSet(rules []json.RawMessage) (ruleset.Subscription, error) {
	id := fmt.Sprintf("test-extra-%d", extraSeq.Add(1))
	a := ruleset.Artifact{Format: ruleset.FormatVersion, ID: id, Name: id, Version: "1.0.0", Rules: rules}
	subs, err := policyctltest.WriteRuleSets(r.t.TempDir(), a)
	if err != nil {
		return ruleset.Subscription{}, err
	}
	return subs[0], nil
}

// controller opens the control plane of an addon: the reference catalog,
// the rules saved so far and the configuration's bootstrap settings.
func (r *testRules) controller(cfg config.Config, capture engine.CapturePolicy) *policyctl.Controller {
	t := r.t
	t.Helper()
	subs := referenceRuleSets(t)
	if len(r.rules) > 0 {
		sub, err := r.ruleSet(r.rules)
		if err != nil {
			t.Fatal(err)
		}
		subs = append(subs, sub)
	}
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sec := cfg.Bootstrap.Security()
	ctl, err := policyctl.Open(context.Background(), policyctl.Config{DataDir: dir, Host: policyctl.HostCapabilities{HostKind: policyctl.HostMITMProxy,
		SupportsOnUnsupported: true, SupportsFileOperations: true, SupportsHostRoutes: true},
		Bootstrap: policyctl.Bootstrap{RuleSets: subs, Mode: cfg.Bootstrap.Mode, MaskStyle: cfg.Bootstrap.MaskStyle, AliasDomain: cfg.Bootstrap.AliasDomain, Security: &sec},
		Budget:    cfg.Budget(), Capture: capture})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ctl.Close() })
	return ctl
}

// controllers maps a test addon to its control plane.
var controllers sync.Map

func controllerOf(t testing.TB, a *Addon) *policyctl.Controller {
	t.Helper()
	c, ok := controllers.Load(a)
	if !ok {
		t.Fatal("no controller for the addon")
	}
	return c.(*policyctl.Controller)
}

// setPolicy changes the running policy of an addon like a console edit.
func setPolicy(t testing.TB, a *Addon, fn func(*policystore.RuntimePolicy)) {
	t.Helper()
	ctl := controllerOf(t, a)
	if _, err := ctl.Mutate(context.Background(), policyctl.Change{Actor: "L:test", ExpectedRevision: ctl.Current().Revision}, func(p *policystore.RuntimePolicy) error {
		fn(p)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// setSecurity switches on_unsupported and file_operations at runtime.
func setSecurity(t testing.TB, a *Addon, unsupported, files string) {
	t.Helper()
	setPolicy(t, a, func(p *policystore.RuntimePolicy) {
		if unsupported != "" {
			p.Security.OnUnsupported = unsupported
		}
		if files != "" {
			p.Security.FileOperations = files
		}
	})
}

// rulesOf adds rules to a running addon.
func rulesOf(t testing.TB, a *Addon) *testRules {
	t.Helper()
	return &testRules{t: t, catalog: a.catalog, ctl: controllerOf(t, a)}
}
