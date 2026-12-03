package console_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	console "github.com/andreeyka/llm-guard/console"
)

func TestExactRoutesAndServiceBindings(t *testing.T) {
	paths, operations := map[string]bool{}, map[console.Operation]bool{}
	for _, route := range console.Routes {
		if route.Authentication == "" {
			t.Errorf("%s has no authentication policy", route.Operation)
		}
		if route.Operation == console.OpTicketIssue && route.Authentication != console.AuthManagement {
			t.Error("ticket issuance must require management authority")
		}
		if route.Operation == console.OpTicketExchange && route.Authentication != console.AuthTicket {
			t.Error("exchange must require a one-time ticket")
		}
		key := route.Method + " " + route.Path
		if paths[key] || operations[route.Operation] {
			t.Errorf("ambiguous route %s / %s", key, route.Operation)
		}
		paths[key], operations[route.Operation] = true, true
		if route.Path == "" || strings.ContainsAny(route.Path, "{}?*") || strings.HasPrefix(route.Path, "/") {
			t.Errorf("route cannot be mounted exactly under a base path: %q", route.Path)
		}
		service, method, ok := strings.Cut(route.Service, ".")
		if !ok {
			t.Fatalf("invalid binding %q", route.Service)
		}
		var implementation any = console.UnimplementedServices{}
		if service == "TicketBroker" {
			implementation = console.UnimplementedTicketBroker{}
		}
		if _, ok := reflect.TypeOf(implementation).MethodByName(method); !ok {
			t.Errorf("%s has no callable contract", route.Service)
		}
	}
}

// The scaffold must not report successful writes, mint credentials, or return
// usable data before implementations replace it. Exercise every exported stub.
func TestStubsFailClosed(t *testing.T) {
	for _, implementation := range []any{
		console.UnimplementedServices{}, console.UnimplementedTransport{},
		console.UnimplementedTicketBroker{},
	} {
		value := reflect.ValueOf(implementation)
		for i := 0; i < value.NumMethod(); i++ {
			method := value.Method(i)
			args := []reflect.Value{reflect.ValueOf(context.Background())}
			for j := 1; j < method.Type().NumIn(); j++ {
				args = append(args, reflect.Zero(method.Type().In(j)))
			}
			out := method.Call(args)
			err, ok := out[len(out)-1].Interface().(error)
			if !ok || !errors.Is(err, console.ErrNotImplemented) {
				t.Errorf("%T.%s did not fail closed: %v", implementation, value.Type().Method(i).Name, err)
			}
			for _, result := range out[:len(out)-1] {
				if !result.IsZero() {
					t.Error("stub returned usable output")
				}
			}
		}
	}
	// The zero local identity and an empty context authenticate nobody.
	if _, err := (console.LocalIdentity{}).Authenticate(context.Background(), console.Credentials{Model: console.ModelL, Credential: "x"}); !errors.Is(err, console.ErrUnauthenticated) {
		t.Fatal(err)
	}
	if err := (console.LocalIdentity{}).Authorize(context.Background(), console.Principal{}, console.Authorization{}); !errors.Is(err, console.ErrForbidden) {
		t.Fatal(err)
	}
	if _, err := console.WithPrincipal(context.Background(), console.Principal{}); !errors.Is(err, console.ErrUnauthenticated) {
		t.Fatal(err)
	}
	if _, err := console.PrincipalFromContext(context.Background()); !errors.Is(err, console.ErrUnauthenticated) {
		t.Fatal(err)
	}
}

func TestCredentialsNotInGenericJSON(t *testing.T) {
	const secret = "test-secret-never-log"
	for _, value := range []any{
		console.Credentials{Credential: secret, Session: secret},
		console.LoginRequest{Credential: secret}, console.Session{Bearer: secret},
		console.Ticket{Token: secret}, console.TicketExchangeRequest{Ticket: secret},
	} {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), secret) {
			t.Errorf("%T leaks credentials through generic JSON", value)
		}
	}
}

func TestMutationWireSchemaAndScope(t *testing.T) {
	input := console.RuleActionRequest{PolicyMutation: console.PolicyMutation{Meta: console.Meta{Schema: console.SchemaV1, InstanceID: "instance-a"}, ExpectedRevision: 7}, Rules: []string{"rule-a"}, Action: "observe"}
	data, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	var got console.RuleActionRequest
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(input, got) {
		t.Fatalf("lost mutation preconditions: %s", data)
	}
	var legacy console.Mutation
	if err := json.Unmarshal([]byte(`{"expected_revision":42}`), &legacy); err != nil || legacy.ExpectedRevision != "42" {
		t.Fatalf("numeric revision: %+v %v", legacy, err)
	}
	for _, route := range console.Routes {
		if route.Operation != console.OpJournalSnippet && route.Operation != console.OpBuilderBacktest {
			continue
		}
		found := false
		for _, scope := range route.RequiredScopes {
			found = found || scope == console.ScopeReveal
		}
		if !found {
			t.Errorf("%s lacks %s", route.Operation, console.ScopeReveal)
		}
	}
	for _, route := range console.Routes {
		if route.Method != "GET" && route.Authentication == console.AuthSession && len(route.RequiredScopes) > 0 &&
			route.Operation != console.OpSessionLogout && route.Operation != console.OpRuleSetsPreview && route.Operation != console.OpRuleSetsManifest &&
			route.Operation != console.OpRulesPlayground {
			edit := false
			for _, scope := range route.RequiredScopes {
				edit = edit || scope == console.ScopeEdit
			}
			if !edit {
				t.Errorf("mutation %s does not require edit", route.Operation)
			}
		}
	}
}
