package engine

import (
	"fmt"
	"strings"
)

// RouteContext describes one exchange for policy selection. Every field is
// optional; hosts fill what they know.
type RouteContext struct {
	EndpointID string `json:"endpoint_id,omitempty"`
	Host       string `json:"host,omitempty"`
	Provider   string `json:"provider,omitempty"`
	Model      string `json:"model,omitempty"`
	Operation  string `json:"operation,omitempty"`
	Caller     string `json:"caller,omitempty"`
}

// RouteMatcher selects exchanges. Each list holds case-insensitive patterns
// in which '*' matches any run of characters. An empty list matches any
// value; every non-empty list must match its RouteContext field.
type RouteMatcher struct {
	Endpoints  []string `json:"endpoints,omitempty"`
	Hosts      []string `json:"hosts,omitempty"`
	Providers  []string `json:"providers,omitempty"`
	Models     []string `json:"models,omitempty"`
	Operations []string `json:"operations,omitempty"`
	Callers    []string `json:"callers,omitempty"`
}

// RouteEntry binds the exchanges its matcher selects to a policy, and so to
// that policy's mode and rules.
type RouteEntry struct {
	ID     string       `json:"id"`
	Name   string       `json:"name,omitempty"`
	Match  RouteMatcher `json:"match"`
	Policy *Policy      `json:"-"`
}

// PolicyRouter chooses the policy of an exchange: the first route whose
// matcher selects it, or the default. It is immutable and safe for
// concurrent use; hosts publish a new router to change routes.
type PolicyRouter struct {
	def    *Policy
	routes []compiledRoute
}

type compiledRoute struct {
	entry  RouteEntry
	fields [6][]glob
}

// NewPolicyRouter validates and copies the routes. Route IDs must be unique
// and non-empty, patterns non-empty, and every route needs a compiled
// policy. A nil default leaves unmatched exchanges without a policy.
func NewPolicyRouter(defaultPolicy *Policy, routes []RouteEntry) (*PolicyRouter, error) {
	if defaultPolicy != nil && !defaultPolicy.usable() {
		return nil, invalid("the default route policy is not compiled")
	}
	r := &PolicyRouter{def: defaultPolicy, routes: make([]compiledRoute, 0, len(routes))}
	seen := map[string]bool{}
	for i, e := range routes {
		at := fmt.Sprintf("routes[%d]", i)
		switch {
		case strings.TrimSpace(e.ID) == "":
			return nil, routeError(at+".id", "a route needs an id")
		case seen[e.ID]:
			return nil, routeError(at+".id", "duplicate route id "+e.ID)
		case !e.Policy.usable():
			return nil, routeError(at+".policy", "a route needs a compiled policy")
		}
		seen[e.ID] = true
		c := compiledRoute{entry: e}
		c.entry.Match = RouteMatcher{}
		for j, list := range e.Match.lists() {
			for k, pattern := range list {
				if strings.TrimSpace(pattern) == "" {
					return nil, routeError(fmt.Sprintf("%s.match.%s[%d]", at, matcherFields[j], k), "an empty pattern")
				}
				c.fields[j] = append(c.fields[j], compileGlob(pattern))
			}
			*c.entry.Match.list(j) = append([]string(nil), list...)
		}
		r.routes = append(r.routes, c)
	}
	return r, nil
}

func routeError(field, message string) *Fault {
	return &Fault{Code: CodeInvalidPolicy, Stage: StageCompile, Diagnostics: []Diagnostic{{Code: "invalid_route", Field: field, Message: message}}}
}

// Select returns the policy of the first matching route and its ID, or the
// default policy and "". A nil router selects nothing.
func (r *PolicyRouter) Select(ctx RouteContext) (pol *Policy, routeID string) {
	if r == nil {
		return nil, ""
	}
	values := [6]string{ctx.EndpointID, ctx.Host, ctx.Provider, ctx.Model, ctx.Operation, ctx.Caller}
	for i := range r.routes {
		route := &r.routes[i]
		if route.matches(values) {
			return route.entry.Policy, route.entry.ID
		}
	}
	return r.def, ""
}

// Default returns the policy of exchanges no route selects.
func (r *PolicyRouter) Default() *Policy {
	if r == nil {
		return nil
	}
	return r.def
}

// Routes returns a copy of the routes in precedence order.
func (r *PolicyRouter) Routes() []RouteEntry {
	if r == nil {
		return nil
	}
	out := make([]RouteEntry, len(r.routes))
	for i, c := range r.routes {
		out[i] = c.entry
		for j := range len(c.fields) {
			*out[i].Match.list(j) = append([]string(nil), *c.entry.Match.list(j)...)
		}
	}
	return out
}

var matcherFields = [6]string{"endpoints", "hosts", "providers", "models", "operations", "callers"}

func (m *RouteMatcher) lists() [6][]string {
	return [6][]string{m.Endpoints, m.Hosts, m.Providers, m.Models, m.Operations, m.Callers}
}

func (m *RouteMatcher) list(i int) *[]string {
	return [6]*[]string{&m.Endpoints, &m.Hosts, &m.Providers, &m.Models, &m.Operations, &m.Callers}[i]
}

func (c *compiledRoute) matches(values [6]string) bool {
	for i, globs := range c.fields {
		if len(globs) == 0 {
			continue
		}
		value := strings.ToLower(values[i])
		matched := false
		for _, g := range globs {
			if g.match(value) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// glob is a lowercase pattern split at its '*' wildcards.
type glob []string

func compileGlob(pattern string) glob { return strings.Split(strings.ToLower(pattern), "*") }

// match reports whether the lowercase value matches. The first piece is a
// prefix, the last a suffix, and the pieces between occur in order.
func (g glob) match(value string) bool {
	if len(g) == 1 {
		return value == g[0]
	}
	first, last := g[0], g[len(g)-1]
	if len(value) < len(first)+len(last) || !strings.HasPrefix(value, first) || !strings.HasSuffix(value, last) {
		return false
	}
	rest := value[len(first) : len(value)-len(last)]
	for _, piece := range g[1 : len(g)-1] {
		i := strings.Index(rest, piece)
		if i < 0 {
			return false
		}
		rest = rest[i+len(piece):]
	}
	return true
}
