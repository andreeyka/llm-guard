package engine_test

import (
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/ruleset"
)

func TestRevisionSaltChangesOnlyIdentity(t *testing.T) {
	spec := ignoreExceptionsSpec()
	plain := compile(t, spec).Revision()
	salt := []byte("instance-one")
	spec.RevisionSalt = salt
	p := compile(t, spec)
	if !strings.HasPrefix(string(p.Revision()), "s1-") {
		t.Fatal("salted revision lacks format marker")
	}
	if p.Revision() == plain || p.Revision() != compile(t, spec).Revision() {
		t.Fatal("salted revision not distinct and stable")
	}
	salt[0] = 'X'
	if p.Revision() == compile(t, spec).Revision() {
		t.Fatal("different salt did not change revision")
	}
	// The salt changes neither exception application nor the protected text.
	w := newWorld(t, withSpec(func(s *engine.PolicySpec) { *s = spec }))
	defer w.eng.Close(bg)
	x := w.begin(engine.OpenAIChat, false)
	defer x.Finish(bg, engine.Delivery{Outcome: engine.DeliveryRejected})
	got := w.mask(x, engine.OpenAIChat, chatRequest("tk-abcd1234", false))
	if string(got.Body) != string(chatRequest("tk-abcd1234", false)) {
		t.Fatal("salt changed exception behavior")
	}
}

func TestRevisionSaltEmptyMatchesLegacyRevision(t *testing.T) {
	for _, ignore := range []bool{false, true} {
		spec := ignoreExceptionsSpec()
		spec.IgnoreExceptions = ignore
		legacy := struct {
			IgnoreExceptions bool `json:",omitempty"`
			Mode             engine.Mode
			Style            engine.Style
			Failure          engine.FailurePolicy
			Budget           engine.BudgetPolicy
			Capture          engine.CapturePolicy
			Creds            engine.CredentialPolicy
		}{ignore, engine.MaskMode, spec.Style, spec.Failure, spec.Budget, spec.Capture, engine.ProviderCredentialsAllow}
		base, err := ruleset.Compile(ruleset.Input{Builtins: spec.Builtins, Layers: []catalog.LayerFile{{Name: spec.Layers[0].Name, Data: spec.Layers[0].YAML}}, IgnoreExceptions: ignore, Bound: []any{legacy}})
		if err != nil {
			t.Fatal(err)
		}
		for _, salt := range [][]byte{nil, {}} {
			spec.RevisionSalt = salt
			if string(compile(t, spec).Revision()) != base.Revision {
				t.Fatal("empty salt changed pre-salt revision")
			}
		}
	}
}
