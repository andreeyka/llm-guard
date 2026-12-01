package inspector

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine/rules"
)

func reviewHash(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:6]) }

// Oracle 1: History (read only) exposes an unkeyed hash of the full exceptions YAML.
func TestReviewHistoryExceptionHashOracle(t *testing.T) {
	f := newServiceFixture(t)
	historyFixture(t, f)
	if err := f.manager.AddException(rules.Exception{Value: "secret-token-42"}, rulesmgr.Audit{}); err != nil {
		t.Fatal(err)
	}
	if err := f.manager.RemoveException(rules.Exception{Value: "secret-token-42"}, rulesmgr.Audit{}); err != nil {
		t.Fatal(err)
	}
	ctx := as(t, console.ScopeRead)
	page, err := f.svc.History(ctx, console.HistoryRequest{RuleRequest: console.RuleRequest{Meta: meta}})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range page.Items {
		if e.Target != "exceptions" {
			continue
		}
		t.Logf("exceptions entry: after=%q afterVersion=%q", e.After, e.AfterVersion)
		for _, guess := range []string{"other-token-99", "secret-token-42"} {
			cand := "- value: " + guess + "\n"
			if reviewHash(cand) == e.AfterVersion || reviewHash(cand) == e.BeforeVersion {
				t.Logf("ORACLE: guessed %q from AfterVersion without reveal", guess)
				found = true
			}
		}
	}
	if found {
		t.Error("history version reveals the exception value")
	}
}

func TestReviewVersionsPreserveCompareAndSet(t *testing.T) {
	for _, examples := range []bool{false, true} {
		f := newServiceFixture(t)
		historyFixture(t, f)
		source := inventoryRule
		if examples {
			source = strings.Replace(source, `"layout":`, `"examples":{"match":["INV-4242"]},"layout":`, 1)
		}
		if _, err := f.manager.SaveRule([]byte(source), ""); err != nil {
			t.Fatal(err)
		}
		scopes := []console.Scope{console.ScopeRead, console.ScopeEdit}
		if examples {
			scopes = append(scopes, console.ScopeReveal)
		}
		ctx := as(t, scopes...)
		get := func() console.RuleSource {
			src, err := f.svc.Source(ctx, console.RuleRequest{Meta: meta, Rule: "inventory"})
			if err != nil || src.Version == "" {
				t.Fatal(src, err)
			}
			return src
		}
		before := get()
		req := console.SaveRuleRequest{Mutation: console.Mutation{Meta: meta, ExpectedRevision: before.Revision}, Rule: "inventory", ExpectedVersion: before.Version, Source: strings.Replace(source, `"category":`, `"title":"Changed","category":`, 1)}
		if _, err := f.svc.Save(ctx, req); err != nil {
			t.Fatal(err)
		}
		after := get()
		req.ExpectedRevision = after.Revision
		if _, err := f.svc.Save(ctx, req); err == nil {
			t.Fatal("stale save accepted")
		}
		del := console.DeleteRuleRequest{Mutation: console.Mutation{Meta: meta, ExpectedRevision: after.Revision}, Rule: "inventory", ExpectedVersion: before.Version}
		if _, err := f.svc.Delete(ctx, del); err == nil {
			t.Fatal("stale delete accepted")
		}
		del.ExpectedVersion = after.Version
		if _, err := f.svc.Delete(ctx, del); err != nil {
			t.Fatal(err)
		}
		page, err := f.svc.History(ctx, console.HistoryRequest{RuleRequest: console.RuleRequest{Meta: meta, Rule: "inventory"}})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range page.Items {
			if e.Before != "" && e.BeforeVersion == "" || e.After != "" && e.AfterVersion == "" {
				t.Fatal("authorized history lost versions", e)
			}
		}
		if examples {
			page, err = f.svc.History(as(t, console.ScopeRead), console.HistoryRequest{RuleRequest: console.RuleRequest{Meta: meta, Rule: "inventory"}})
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range page.Items {
				if e.BeforeVersion != "" || e.AfterVersion != "" {
					t.Fatal("historical example hash exposed", e)
				}
			}
		}
	}
}

// Oracle 2: Source/Catalog (read only) expose an unkeyed hash of the rule YAML with examples.
func TestReviewRuleVersionExamplesOracle(t *testing.T) {
	f := newServiceFixture(t)
	historyFixture(t, f)
	source := strings.Replace(inventoryRule, `"layout":`, `"examples":{"match":["INV-4242"]},"layout":`, 1)
	if _, err := f.manager.SaveRule([]byte(source), ""); err != nil {
		t.Fatal(err)
	}
	full := f.manager.Snapshot().RuleYAML["inventory"]
	src, err := f.svc.Source(as(t, console.ScopeRead), console.RuleRequest{Meta: meta, Rule: "inventory"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(src.YAML, "INV-4242") {
		t.Fatal("examples shown")
	}
	versions := []string{src.Version}
	catalog, err := f.svc.Catalog(as(t, console.ScopeRead), console.Request{Meta: meta})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range catalog.Rules {
		if r.ID == "inventory" {
			versions = append(versions, r.Version)
		}
	}
	page, err := f.svc.History(as(t, console.ScopeRead), console.HistoryRequest{RuleRequest: console.RuleRequest{Meta: meta}})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range page.Items {
		if e.Rule == "inventory" {
			versions = append(versions, e.BeforeVersion, e.AfterVersion)
		}
	}
	for _, version := range versions {
		if version != "" {
			t.Errorf("hidden examples have version %q", version)
		}
		for _, guess := range []string{"INV-1111", "INV-4242"} {
			if reviewHash(strings.Replace(full, "INV-4242", guess, 1)) == version {
				t.Errorf("ORACLE: guessed example %q from Source.Version without reveal", guess)
			}
		}
	}

}

func TestReviewRevisionReplayOracle(t *testing.T) {
	f := newServiceFixture(t)
	if err := f.manager.AddException(rules.Exception{Value: "secret-token-42"}, rulesmgr.Audit{}); err != nil {
		t.Fatal(err)
	}
	catalog, err := f.svc.Catalog(as(t, console.ScopeRead), console.Request{Meta: meta})
	if err != nil {
		t.Fatal(err)
	}
	for _, guess := range []string{"other-token-99", "secret-token-42"} {
		local, err := rulesmgr.New(t.TempDir(), false)
		if err != nil {
			t.Fatal(err)
		}
		if err = local.AddException(rules.Exception{Value: guess}, rulesmgr.Audit{}); err != nil {
			t.Fatal(err)
		}
		if local.Snapshot().Revision == catalog.Revision {
			t.Errorf("ORACLE: recovered %q", guess)
		}
	}
}
