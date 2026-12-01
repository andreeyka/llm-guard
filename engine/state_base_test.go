package engine_test

import (
	"context"
	"testing"

	"github.com/andreeyka/llm-guard/engine"
)

func TestStateBaseScopeAndChain(t *testing.T) {
	p := engine.StateSnapshot{ChainID: "chain"}
	hinted := p.WithBase(scope, "parent")
	if _, ok := p.Base(scope); ok {
		t.Fatal("original mutated")
	}
	if id, ok := hinted.Base(scope); !ok || id != "parent" {
		t.Fatal(id, ok)
	}
	other := scope
	other.Backend = "other"
	if _, ok := hinted.Base(other); ok {
		t.Fatal("scope mismatch accepted")
	}
	hinted.ChainID = "other"
	if _, ok := hinted.Base(scope); ok {
		t.Fatal("chain mismatch accepted")
	}
	if _, ok := p.WithBase(scope, "").Base(scope); ok {
		t.Fatal("empty hint")
	}
}

type externalBaseStore struct {
	engine.StateStore
	base string
}

func (s *externalBaseStore) Load(ctx context.Context, scope engine.Scope, id string) (engine.StateSnapshot, bool, error) {
	p, ok, err := s.StateStore.Load(ctx, scope, id)
	return p.WithBase(scope, id), ok, err
}
func (s *externalBaseStore) Publish(ctx context.Context, scope engine.Scope, id string, p engine.StateSnapshot) error {
	s.base, _ = p.Base(scope)
	return s.StateStore.Publish(ctx, scope, id, p)
}
func TestStateBaseExternalExchange(t *testing.T) {
	var store *externalBaseStore
	w := newWorld(t, withDeps(func(d *engine.Dependencies) { store = &externalBaseStore{StateStore: d.State}; d.State = store }))
	tok := publishResponses(t, w, scope, "parent", email)
	x := w.begin(engine.OpenAIResponses, false)
	w.mask(x, engine.OpenAIResponses, `{"model":"m","store":true,"previous_response_id":"parent","input":"hello"}`)
	x.Restore(bg, jsonInfo(engine.OpenAIResponses), []byte(responsesResponse("child", tok)))
	x.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded})
	if store.base != "parent" {
		t.Fatalf("hint lost through Exchange: %q", store.base)
	}
}
