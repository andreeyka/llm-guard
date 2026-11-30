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
	legacy := 0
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
		if route.LegacyPath != "" {
			legacy++
		}
		for _, parameter := range []string{"flow", "rule", "kind", "revision", "hit"} {
			if strings.Contains(route.LegacyPath, "{"+parameter+"}") {
				found := false
				for _, q := range route.Query {
					found = found || q == parameter
				}
				if !found {
					t.Errorf("%s loses path parameter %s", key, parameter)
				}
			}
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
	if legacy != 38 {
		t.Errorf("legacy routes = %d, want 36 inspector + 2 session", legacy)
	}
}

// The scaffold must not report successful writes, mint credentials, or return
// usable data before implementations replace it. Exercise every exported stub.
func TestStubsFailClosed(t *testing.T) {
	for _, implementation := range []any{
		console.UnimplementedServices{}, console.UnimplementedTransport{},
		console.UnimplementedTicketBroker{},
		console.ManagementIdentity{}, console.ScopedIdentity{},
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
	input := console.SaveRuleRequest{Mutation: console.Mutation{Meta: console.Meta{Schema: console.SchemaV1, InstanceID: "instance-a"}, ExpectedRevision: "r1"}, Rule: "rule-a", ExpectedVersion: "v1"}
	data, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	var got console.SaveRuleRequest
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(input, got) {
		t.Fatalf("lost mutation preconditions: %s", data)
	}
	for _, route := range console.Routes {
		if route.Operation != console.OpRulesPromoteCommit && route.Operation != console.OpJournalSnippet && route.Operation != console.OpRulesBacktest {
			continue
		}
		want := console.ScopeReveal
		if route.Operation == console.OpRulesPromoteCommit {
			want = console.ScopePromote
		}
		found := false
		for _, scope := range route.RequiredScopes {
			found = found || scope == want
		}
		if !found {
			t.Errorf("%s lacks %s", route.Operation, want)
		}
	}
}
