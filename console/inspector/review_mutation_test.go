package inspector

import (
	"errors"
	"github.com/andreeyka/llm-guard/console"
	"strings"
	"testing"
)

func TestPrivateMutationWithoutVersionIsForbidden(t *testing.T) {
	f := newServiceFixture(t)
	source := strings.Replace(inventoryRule, `"layout":`, `"examples":{"match":["INV-4242"]},"layout":`, 1)
	if _, err := f.manager.SaveRule([]byte(source), ""); err != nil {
		t.Fatal(err)
	}
	ctx := as(t, console.ScopeRead, console.ScopeEdit)
	mut := console.Mutation{Meta: meta, ExpectedRevision: f.manager.Snapshot().Revision}
	for _, version := range []string{"", "stale"} {
		_, err := f.svc.Save(ctx, console.SaveRuleRequest{Mutation: mut, Rule: "inventory", Source: inventoryRule, ExpectedVersion: version})
		if !errors.Is(err, console.ErrForbidden) {
			t.Errorf("save version %q: %v", version, err)
		}
		_, err = f.svc.Delete(ctx, console.DeleteRuleRequest{Mutation: mut, Rule: "inventory", ExpectedVersion: version})
		if !errors.Is(err, console.ErrForbidden) {
			t.Errorf("delete version %q: %v", version, err)
		}
	}
}
