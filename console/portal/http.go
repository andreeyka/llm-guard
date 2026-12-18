package portal

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/andreeyka/llm-guard/console/localauth"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/andreeyka/llm-guard/console"
)

// MaxBody is the maximum size in bytes of a JSON request body.
const MaxBody = 2 << 20

// MenuMarker is the exact description of the CPA resource menu entry that
// Management Center recognizes as the scoped (model S) portal.
const MenuMarker = "llmguard.portal_s.v1"

// Config configures a [Portal]. ListenerURL is the absolute http(s) URL the
// portal is served at. Broker is required for model S and then needs an
// https listener of the broker's origin and at least one MCOrigins entry.
// MCOrigins and ManagementOrigin are the browser origins allowed to call the
// CPA management routes and to frame the portal (ManagementOrigin only for
// model M). Local authenticates model L credentials.
type Config struct {
	Transport        console.UITransportConfig
	Service          console.UITransport
	Local            console.LocalIdentity
	Broker           *Broker
	ListenerURL      string
	MCOrigins        []string
	ManagementOrigin string
	// Operations is the installed service allowlist. Nil keeps all service
	// routes; an empty non-nil list exposes only authentication endpoints.
	Operations []console.Operation
}

// Portal serves the console shell, its assets and the JSON API of the
// configured transport, enforcing authentication, origin checks and
// security headers.
type Portal struct {
	sessions *localauth.Sessions
	failures localauth.Failures
	cfg      Config
	origin   string
	routes   map[string]console.Route
	assets   map[string]asset
}

// New validates c and builds the portal. It returns console.ErrInvalid for
// an inconsistent configuration.
func New(c Config) (*Portal, error) {
	if err := c.Transport.Validate(); err != nil {
		return nil, err
	}
	if c.Service == nil || c.Transport.Schema != 1 || c.Transport.InstanceID == "" {
		return nil, console.ErrInvalid
	}
	if c.Transport.Model != console.ModelL && c.Transport.Model != console.ModelM && c.Transport.Model != console.ModelS {
		return nil, console.ErrInvalid
	}
	u, err := url.Parse(c.ListenerURL)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, console.ErrInvalid
	}
	origin := u.Scheme + "://" + u.Host
	if c.Broker != nil && (u.Scheme != "https" || origin != c.Broker.cfg.Origin || c.Transport.InstanceID != c.Broker.cfg.InstanceID || len(c.MCOrigins) == 0) {
		return nil, console.ErrInvalid
	}
	if c.Transport.Model == console.ModelS && c.Broker == nil {
		return nil, console.ErrInvalid
	}
	if c.Local.Credential != nil && (c.Local.InstanceID != c.Transport.InstanceID || c.Local.Subject == "") {
		return nil, console.ErrInvalid
	}
	c.MCOrigins = append([]string(nil), c.MCOrigins...)
	c.Local.Grants = append([]console.Scope(nil), c.Local.Grants...)
	for _, o := range c.MCOrigins {
		if !validOrigin(o) || o == origin {
			return nil, console.ErrInvalid
		}
	}
	if c.ManagementOrigin != "" {
		if !console.ValidBrowserOrigin(c.ManagementOrigin, true) {
			return nil, console.ErrInvalid
		}
		if c.Broker != nil && c.ManagementOrigin == origin {
			return nil, console.ErrInvalid
		}
	}
	p := &Portal{cfg: c, origin: origin, routes: map[string]console.Route{}}
	if key, ok := c.Local.Credential.(localauth.Key); ok {
		p.sessions = localauth.New(key, nil)
	}
	for _, r := range console.Routes {
		if c.Operations != nil && r.Authentication == console.AuthSession && r.Operation != console.OpSessionLogout {
			found := false
			for _, op := range c.Operations {
				found = found || op == r.Operation
			}
			if !found {
				continue
			}
		}
		p.routes[r.Method+" "+r.Path] = r
	}
	if err = p.mountAssets(); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *Portal) headers(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	ancestors := "'none'"
	origins := append([]string(nil), p.cfg.MCOrigins...)
	if p.cfg.Transport.Model == console.ModelM && p.cfg.ManagementOrigin != "" {
		origins = append(origins, p.cfg.ManagementOrigin)
	}
	if len(origins) > 0 {
		ancestors = strings.Join(origins, " ")
	}

	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors "+ancestors+"; base-uri 'none'; object-src 'none'; form-action 'none'")
}

func (p *Portal) fail(w http.ResponseWriter, err error) {
	problem, status := console.ProblemFor(err)
	if status == 401 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="llm-guard"`)
	}
	writeJSON(w, status, console.ErrorResponse{Meta: p.cfg.Transport.Meta, Error: problem})
}
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func bearer(r *http.Request) string {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}

// Local and scoped credentials share one failure budget for this portal.
func (p *Portal) authFailures() interface {
	Blocked(*http.Request) (time.Duration, bool)
	Fail(*http.Request, string)
} {
	if p.sessions != nil {
		return p.sessions
	}
	return &p.failures
}

func (p *Portal) rateLimited(w http.ResponseWriter, r *http.Request) bool {
	if retry, blocked := p.authFailures().Blocked(r); blocked {
		w.Header().Set("Retry-After", localauth.RetryAfter(retry))
		p.fail(w, console.ErrRateLimited)
		return true
	}
	return false
}

func (p *Portal) authenticate(r *http.Request) (console.Principal, error) {
	if r.Header.Get("Authorization") == "" {
		if p.sessions != nil && p.sessions.Authorized(r) {
			if !p.sessions.CheckCSRF(r) {
				return console.Principal{}, console.ErrForbidden
			}
			return console.Principal{Subject: p.cfg.Local.Subject, InstanceID: p.cfg.Local.InstanceID, Model: console.ModelL, Scopes: p.cfg.Local.Grants}, nil
		}
		return console.Principal{}, console.ErrUnauthenticated
	}
	if _, blocked := p.authFailures().Blocked(r); blocked {
		return console.Principal{}, console.ErrRateLimited
	}
	token := bearer(r)
	if token != "" {
		local, err := p.cfg.Local.Authenticate(r.Context(), console.Credentials{Model: console.ModelL, Credential: token, InstanceID: p.cfg.Transport.InstanceID})
		if err == nil {
			return local, nil
		}
		if p.cfg.Broker != nil {
			scoped, err := p.cfg.Broker.Authenticate(r.Context(), console.Credentials{Model: console.ModelS, Session: token, InstanceID: p.cfg.Transport.InstanceID, Origin: r.Header.Get("Origin")})
			if err == nil {
				return scoped, nil
			}
		}
	}
	p.authFailures().Fail(r, "console authentication failed")
	return console.Principal{}, console.ErrUnauthenticated
}

// originOK checks the browser origin of a request. A model L portal without
// a broker is its own listener: same-origin is judged against the request's
// Host (it may listen on every address), like the local session cookie.
func (p *Portal) originOK(r *http.Request, required bool) bool {
	if p.cfg.Transport.Model == console.ModelL && p.cfg.Broker == nil {
		if required && r.Header.Get("Origin") == "" {
			return false
		}
		return localauth.SameOrigin(r)
	}
	return originOK(r, p.origin, required)
}

func originOK(r *http.Request, origin string, required bool) bool {
	value := r.Header.Get("Origin")
	if value != "" && value != origin {
		return false
	}
	if required && value == "" {
		return false
	}
	site := r.Header.Get("Sec-Fetch-Site")
	return site == "" || site == "same-origin" || site == "none"
}

func decode(w http.ResponseWriter, r *http.Request, v any) error {
	typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || typ != "application/json" {
		return console.ErrInvalid
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxBody))
	d.DisallowUnknownFields()
	if err = d.Decode(v); err != nil {
		return console.ErrInvalid
	}
	if d.Decode(new(any)) != io.EOF {
		return console.ErrInvalid
	}
	return nil
}

// ServeHTTP serves sign-in and sign-out, assets, ticket exchange and the
// installed API routes under the transport's base path. Other paths get 404.
func (p *Portal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.headers(w)
	var logoutPrincipal *console.Principal
	if r.URL.Path == p.cfg.Transport.BasePath+"session" {
		if r.Method == http.MethodDelete && r.Header.Get("Authorization") != "" {
			principal, err := p.authenticate(r)
			if errors.Is(err, console.ErrRateLimited) {
				if !p.rateLimited(w, r) {
					p.fail(w, err)
				}
				return
			}
			// Credential failure and cross-origin refusal must have the same wire
			// response; authentication still accounts for failed guesses first.
			if err != nil || !p.originOK(r, false) || (principal.Model == console.ModelL && !localauth.SameOrigin(r)) {
				p.fail(w, console.ErrForbidden)
				return
			}
			if p.sessions != nil && principal.Model == console.ModelL {
				p.sessions.ServeHTTP(w, r)
				return
			}
			logoutPrincipal = &principal
		} else if p.sessions != nil {
			p.sessions.ServeHTTP(w, r)
			return
		}
	}
	if p.serveAsset(w, r) {
		return
	}
	if !strings.HasPrefix(r.URL.Path, p.cfg.Transport.BasePath) {
		http.NotFound(w, r)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, p.cfg.Transport.BasePath)
	route, ok := p.routes[r.Method+" "+path]
	if !ok || route.Operation == console.OpTicketIssue {
		http.NotFound(w, r)
		return
	}
	if !p.originOK(r, route.Operation == console.OpTicketExchange) {
		p.fail(w, console.ErrForbidden)
		return
	}
	if route.Operation == console.OpTicketExchange {
		if r.URL.RawQuery != "" {
			p.fail(w, console.ErrInvalid)
			return
		}
		if p.cfg.Broker == nil {
			http.NotFound(w, r)
			return
		}
		if p.rateLimited(w, r) {
			return
		}
		var wire console.TicketExchangeWire
		if err := decode(w, r, &wire); err != nil {
			p.fail(w, err)
			return
		}
		s, err := p.cfg.Broker.Exchange(r.Context(), console.TicketExchangeRequest{Meta: wire.Meta, Ticket: wire.Ticket, Binding: wire.Binding})
		if err != nil {
			if errors.Is(err, console.ErrUnauthenticated) || errors.Is(err, console.ErrForbidden) {
				p.authFailures().Fail(r, "console ticket exchange failed")
			}
			p.fail(w, err)
			return
		}
		writeJSON(w, 200, console.SessionWire{Meta: s.Meta, Principal: s.Principal, Session: s.Bearer, ExpiresAt: s.ExpiresAt})
		return
	}
	var principal console.Principal
	var err error
	if logoutPrincipal != nil {
		principal = *logoutPrincipal
	} else {
		principal, err = p.authenticate(r)
	}
	if err != nil {
		if errors.Is(err, console.ErrRateLimited) {
			if !p.rateLimited(w, r) {
				p.fail(w, err)
			}
			return
		}
		p.fail(w, err)
		return
	}
	if route.Operation == console.OpSessionLogin {
		p.fail(w, console.ErrNotFound)
		return
	}
	p.operation(w, r, route, principal)
}

func (p *Portal) operation(w http.ResponseWriter, r *http.Request, route console.Route, principal console.Principal) {
	if principal.InstanceID != p.cfg.Transport.InstanceID {
		p.fail(w, console.ErrForbidden)
		return
	}
	if err := principal.Allows(route.RequiredScopes...); err != nil {
		p.fail(w, err)
		return
	}
	ctx, err := console.WithPrincipal(r.Context(), principal)
	if err != nil {
		p.fail(w, err)
		return
	}
	ctx = console.WithRemoteAddress(ctx, r.RemoteAddr)
	if route.Operation == console.OpTicketRevoke || route.Operation == console.OpSessionLogout {
		if r.URL.RawQuery != "" {
			p.fail(w, console.ErrInvalid)
			return
		}
		if p.cfg.Broker == nil {
			p.fail(w, console.ErrNotFound)
			return
		}
		var req console.RevokeRequest
		if err = decode(w, r, &req); err != nil {
			p.fail(w, err)
			return
		}
		if route.Operation == console.OpSessionLogout {
			req = console.RevokeRequest{Meta: req.Meta, SessionID: principal.SessionID}
		}
		out, e := p.cfg.Broker.Revoke(ctx, req)
		if e != nil {
			p.fail(w, e)
			return
		}
		writeJSON(w, 200, out)
		return
	}
	if route.Operation == console.OpTicketIssue {
		if r.URL.RawQuery != "" {
			p.fail(w, console.ErrInvalid)
			return
		}
		if p.cfg.Broker == nil {
			p.fail(w, console.ErrNotFound)
			return
		}
		var req console.TicketIssueRequest
		if err = decode(w, r, &req); err != nil {
			p.fail(w, err)
			return
		}
		out, e := p.cfg.Broker.Issue(ctx, req)
		if e != nil {
			p.fail(w, e)
			return
		}
		writeJSON(w, 200, console.TicketWire{Meta: out.Meta, ID: out.ID, Ticket: out.Token, Binding: out.Binding, ExpiresAt: out.ExpiresAt})
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBody))
	if err != nil {
		p.fail(w, console.ErrInvalid)
		return
	}
	if r.Method == "GET" && len(bytes.TrimSpace(body)) > 0 {
		p.fail(w, console.ErrInvalid)
		return
	}
	if r.Method != "GET" {
		typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || typ != "application/json" {
			p.fail(w, console.ErrInvalid)
			return
		}
	}
	out, err := p.cfg.Service.Call(ctx, console.OperationRequest{Meta: p.cfg.Transport.Meta, Operation: route.Operation, Query: r.URL.Query(), Body: body})
	if err != nil {
		p.fail(w, err)
		return
	}
	if out.Problem != nil {
		status := problemStatus(out.Problem.Code)
		writeJSON(w, status, console.ErrorResponse{Meta: p.cfg.Transport.Meta, Error: *out.Problem})
		return
	}
	if route.Operation == console.OpCapabilitiesGet {
		var caps console.CapabilitySet
		if json.Unmarshal(out.Body, &caps) != nil {
			p.fail(w, console.ErrUnavailable)
			return
		}
		caps.Transport = p.cfg.Transport
		caps.Model = principal.Model
		writeJSON(w, 200, caps)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(200)
	_, _ = w.Write(out.Body)
}

func problemStatus(code string) int {
	switch code {
	case console.CodeInvalid, console.CodeUnsupportedSchema:
		return 400
	case console.CodeUnauthenticated:
		return 401
	case console.CodeForbidden:
		return 403
	case console.CodeNotFound:
		return 404
	case console.CodeConflict:
		return 409
	case console.CodeBudget:
		return 422
	case console.CodeNotImplemented:
		return 501
	default:
		return 503
	}
}

// Registration describes an exact CPA route, without importing its ABI.
// Paths include /v0/management; the SDK adapter strips that prefix on registration.
type Registration struct{ Method, Path, Description string }

// CPA adapts a portal to the CLIProxyAPI plugin host: management routes,
// resource routes and their handlers.
type CPA struct{ p *Portal }

// CPA refuses hosts whose JSON bridge damages strings or int64 values.
func (p *Portal) CPA(negotiatedSchema uint32) (*CPA, error) {
	if negotiatedSchema < console.MinCPAPluginSchema {
		return nil, console.ErrUnsupportedSchema
	}
	return &CPA{p: p}, nil
}

// ManagementRoutes lists the installed API routes to register under the
// management base path. Browser session routes and ticket exchange are
// excluded; ticket issue and revoke and the portal-s page are included only
// with a broker.
func (a *CPA) ManagementRoutes() []Registration {
	out := []Registration{}
	for _, r := range console.Routes {
		if _, ok := a.p.routes[r.Method+" "+r.Path]; !ok {
			continue
		}
		if r.Operation == console.OpSessionLogin || r.Operation == console.OpSessionLogout || r.Operation == console.OpTicketExchange {
			continue
		}
		if a.p.cfg.Broker == nil && (r.Operation == console.OpTicketIssue || r.Operation == console.OpTicketRevoke) {
			continue
		}
		out = append(out, Registration{Method: r.Method, Path: console.DefaultManagementBasePath + r.Path})
	}
	if a.p.cfg.Broker != nil {
		out = append(out, Registration{Method: "GET", Path: console.DefaultManagementBasePath + "portal-s"})
	}
	return out
}

// Management is called only by the CPA protected management dispatcher after
// host authentication. principal is trusted host policy, never request JSON or
// a browser header. A scoped bearer MUST NOT be accepted by that dispatcher.
func (a *CPA) Management(w http.ResponseWriter, r *http.Request, principal console.Principal) {
	p := a.p
	p.headers(w)
	if principal.Model != console.ModelM || principal.Validate() != nil || principal.InstanceID != p.cfg.Transport.InstanceID || principal.Allows(console.ScopeRead) != nil {
		p.fail(w, console.ErrUnauthenticated)
		return
	}
	if !strings.HasPrefix(r.URL.Path, console.DefaultManagementBasePath) {
		http.NotFound(w, r)
		return
	}
	// CPA verifies the key on every call. Browser origins are restricted to the
	// configured MC origins, including when MC is deployed separately from CPA.
	if origin := r.Header.Get("Origin"); origin != "" {
		allowed := origin == p.cfg.ManagementOrigin
		for _, o := range p.cfg.MCOrigins {
			allowed = allowed || o == origin
		}
		if !allowed {
			p.fail(w, console.ErrForbidden)
			return
		}
	}
	path := strings.TrimPrefix(r.URL.Path, console.DefaultManagementBasePath)
	if path == "portal-s" && r.Method == "GET" && p.cfg.Broker != nil {
		writeJSON(w, 200, struct {
			console.Meta
			ListenerURL string          `json:"listener_url"`
			Scopes      []console.Scope `json:"scopes"`
		}{p.cfg.Transport.Meta, p.cfg.ListenerURL, p.cfg.Broker.cfg.Grants})
		return
	}
	route, ok := p.routes[r.Method+" "+path]
	if !ok || route.Operation == console.OpTicketExchange || route.Operation == console.OpSessionLogin || route.Operation == console.OpSessionLogout {
		http.NotFound(w, r)
		return
	}
	p.operation(w, r, route, principal)
}
