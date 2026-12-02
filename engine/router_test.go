package engine_test

import (
	"errors"
	"testing"

	"github.com/andreeyka/llm-guard/engine"
)

func TestPolicyRouter(t *testing.T) {
	mask := compile(t, engine.PolicySpec{Budget: engine.DefaultBudget()})
	observe := compile(t, engine.PolicySpec{Budget: engine.DefaultBudget(), Mode: engine.ObserveMode})
	redact := compile(t, engine.PolicySpec{Budget: engine.DefaultBudget(), Mode: engine.RedactMode})
	router, err := engine.NewPolicyRouter(mask, []engine.RouteEntry{
		{ID: "trial-models", Match: engine.RouteMatcher{Providers: []string{"openai"}, Models: []string{"gpt-*-mini", "o*-preview"}}, Policy: observe},
		{ID: "ci", Name: "CI callers", Match: engine.RouteMatcher{Callers: []string{"ci-*"}}, Policy: redact},
		{ID: "all-openai", Match: engine.RouteMatcher{Hosts: []string{"*.OpenAI.com"}}, Policy: redact},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ctx   engine.RouteContext
		want  *engine.Policy
		route string
	}{
		{engine.RouteContext{Provider: "OpenAI", Model: "gpt-5-mini"}, observe, "trial-models"},
		{engine.RouteContext{Provider: "openai", Model: "o3-preview", Caller: "ci-runner"}, observe, "trial-models"},
		{engine.RouteContext{Provider: "openai", Model: "gpt-5"}, mask, ""},
		{engine.RouteContext{Provider: "anthropic", Model: "gpt-5-mini"}, mask, ""},
		{engine.RouteContext{Caller: "CI-nightly", Model: "gpt-5"}, redact, "ci"},
		{engine.RouteContext{Host: "api.openai.com"}, redact, "all-openai"},
		{engine.RouteContext{Host: "openai.com"}, mask, ""},
		{engine.RouteContext{}, mask, ""},
	} {
		got, route := router.Select(tc.ctx)
		if got != tc.want || route != tc.route {
			t.Errorf("%+v: got %s/%q, want %s/%q", tc.ctx, got.Mode(), route, tc.want.Mode(), tc.route)
		}
	}
	if routes := router.Routes(); len(routes) != 3 || routes[0].ID != "trial-models" || routes[1].Name != "CI callers" || router.Default() != mask {
		t.Fatalf("routes: %+v", routes)
	}

	// Without a default, unmatched exchanges get no policy; a nil router selects nothing.
	bare, err := engine.NewPolicyRouter(nil, []engine.RouteEntry{{ID: "x", Match: engine.RouteMatcher{Endpoints: []string{"gemini"}}, Policy: observe}})
	if err != nil {
		t.Fatal(err)
	}
	if p, id := bare.Select(engine.RouteContext{EndpointID: "Gemini"}); p != observe || id != "x" {
		t.Fatalf("bare match: %v %q", p, id)
	}
	if p, id := bare.Select(engine.RouteContext{EndpointID: "openai-chat"}); p != nil || id != "" {
		t.Fatalf("bare fallback: %v %q", p, id)
	}
	var none *engine.PolicyRouter
	if p, id := none.Select(engine.RouteContext{}); p != nil || id != "" || none.Default() != nil || none.Routes() != nil {
		t.Fatal("nil router selected a policy")
	}

	for name, routes := range map[string][]engine.RouteEntry{
		"missing id":     {{Policy: mask}},
		"duplicate id":   {{ID: "a", Policy: mask}, {ID: "a", Policy: mask}},
		"missing policy": {{ID: "a"}},
		"empty pattern":  {{ID: "a", Policy: mask, Match: engine.RouteMatcher{Models: []string{" "}}}},
	} {
		var fault *engine.Fault
		if _, err := engine.NewPolicyRouter(mask, routes); !errors.As(err, &fault) || fault.Code != engine.CodeInvalidPolicy {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := engine.NewPolicyRouter(&engine.Policy{}, nil); err == nil {
		t.Error("accepted an uncompiled default policy")
	}
}
