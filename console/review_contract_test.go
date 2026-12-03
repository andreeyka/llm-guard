package console_test

import (
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"

	c "github.com/andreeyka/llm-guard/console"
)

func TestGETQueryMatchesDTO(t *testing.T) {
	requests := map[c.Operation]any{
		c.OpHealthStatus: c.Request{}, c.OpAlertsList: c.Request{}, c.OpJournalStats: c.Request{},
		c.OpJournalFacets: c.Request{}, c.OpJournalFlows: c.FlowQuery{}, c.OpJournalFlow: c.FlowRequest{},
		c.OpJournalBody: c.BodyRequest{}, c.OpJournalConversation: c.ConversationRequest{},
		c.OpJournalHits: c.HitsRequest{}, c.OpJournalRuleVersion: c.RuleVersionRequest{},
		c.OpAnalyticsRule: c.AnalyticsRequest{}, c.OpAnalyticsReport: c.Request{}, c.OpVerdictsList: c.RulePageRequest{},
		c.OpJournalSnippet: c.SnippetRequest{}, c.OpAnalyticsCosts: c.Request{}, c.OpCapabilitiesGet: c.Request{},
		c.OpPolicyGet: c.Request{}, c.OpPolicyRevisions: c.RevisionsRequest{}, c.OpPolicyRevisionDiff: c.RevisionDiffRequest{},
		c.OpPolicyExport: c.Request{}, c.OpRuleSetsList: c.Request{}, c.OpRulesCatalog: c.Request{}, c.OpRulesHealth: c.RulesHealthRequest{},
		c.OpRulesDetail: c.RuleRequest{},
		c.OpBuilderMeta: c.Request{}, c.OpBuilderList: c.Request{}, c.OpBuilderGet: c.CustomRuleRequest{}, c.OpExceptionsList: c.Request{},
	}
	var fields func(reflect.Type) []string
	fields = func(typ reflect.Type) []string {
		var names []string
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			if f.Anonymous {
				names = append(names, fields(f.Type)...)
				continue
			}
			name := strings.Split(f.Tag.Get("json"), ",")[0]
			if name != "" && name != "-" {
				names = append(names, name)
			}
		}
		return names
	}
	for _, route := range c.Routes {
		if route.Method != "GET" {
			continue
		}
		request, ok := requests[route.Operation]
		if !ok {
			t.Fatalf("missing request binding for %s", route.Operation)
		}
		want := fields(reflect.TypeOf(request))
		got := append([]string(nil), route.Query...)
		sort.Strings(want)
		sort.Strings(got)
		if !reflect.DeepEqual(want, got) {
			t.Errorf("%s: query %v, DTO %v", route.Operation, got, want)
		}
	}
}

func TestTicketSurfacesAndWireRoundTrip(t *testing.T) {
	for _, route := range c.Routes {
		if len(route.Surfaces) == 0 {
			t.Errorf("no surface for %s", route.Operation)
		}
		if route.Operation == c.OpTicketIssue && !reflect.DeepEqual(route.Surfaces, []c.RouteSurface{c.SurfaceManagement}) {
			t.Fatal("issuer outside management")
		}
		if route.Operation == c.OpTicketExchange && !reflect.DeepEqual(route.Surfaces, []c.RouteSurface{c.SurfaceListener}) {
			t.Fatal("exchange outside listener")
		}
	}
	wire := c.TicketExchangeWire{Meta: c.Meta{Schema: 1, InstanceID: "i"}, Ticket: "opaque-ticket", Binding: c.TicketBinding{Audience: c.TicketAudience, InstanceID: "i", Origin: "https://listener.example", Nonce: "n"}}
	b, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	var got c.TicketExchangeWire
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, wire) {
		t.Fatal("wire lost ticket/binding")
	}
	var revoke c.RevokeRequest
	if err := json.Unmarshal([]byte(`{"all_for_subject":"another-user"}`), &revoke); err == nil {
		t.Fatal("caller-selected subject accepted")
	}
}
