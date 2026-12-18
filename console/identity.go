package console

import (
	"context"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// Scope is a permission a principal holds. Reveal and edit extend read;
// promote extends read and edit.
type Scope string

const (
	ScopeRead    Scope = "read"
	ScopeReveal  Scope = "reveal"
	ScopeEdit    Scope = "edit"
	ScopePromote Scope = "promote"
)

// AccessModel names how a client signs in: L with the local console
// credential, M with the CPA management key, S with a scoped session obtained
// by ticket.
type AccessModel string

const (
	ModelL AccessModel = "L"
	ModelM AccessModel = "M"
	ModelS AccessModel = "S"
)

// IdentityProvider verifies credentials and authorizes against trusted identity.
// Authenticate inputs come from the adapter, not from a JSON principal claim.
// Implementations install the verified Principal in an unexported context key.
type IdentityProvider interface {
	Authenticate(context.Context, Credentials) (Principal, error)
	Authorize(context.Context, Principal, Authorization) error
}

// Credentials is what a transport adapter presents to
// IdentityProvider.Authenticate: the access model, a credential or session
// bearer, the browser origin and the instance. It is never JSON-encoded.
type Credentials struct {
	Model      AccessModel `json:"-"`
	Credential string      `json:"-"`
	Session    string      `json:"-"`
	Origin     string      `json:"-"`
	InstanceID string      `json:"-"`
}

// Principal is a verified identity with its scopes. A zero ExpiresAt means it
// does not expire.
type Principal struct {
	Subject    string      `json:"subject"`
	Model      AccessModel `json:"model"`
	InstanceID string      `json:"instance_id"`
	SessionID  string      `json:"session_id,omitempty"`
	Scopes     []Scope     `json:"scopes"`
	ExpiresAt  time.Time   `json:"expires_at"`
}

// Authorization is the access an operation asks of a principal: the operation,
// the instance it targets and the scopes it requires.
type Authorization struct {
	Operation  Operation
	InstanceID string
	Scopes     []Scope
}

// Identities of the three access models: L is LocalIdentity below; M is the
// CPA management key, verified by the host before portal.CPA.Management; S is
// a scoped session of portal.Broker, which implements IdentityProvider.

// LocalIdentity uses a dedicated console credential even for loopback clients.
// The host supplies the credential matcher, the subject it vouches for and its
// grants; the zero value authenticates nobody.
type LocalIdentity struct {
	Credential interface{ Match(presented string) bool }
	Subject    string
	InstanceID string
	Grants     []Scope
}

// Authenticate accepts an L credential of this instance that the matcher
// confirms and returns a principal with the configured grants. Any other
// credential fails with ErrUnauthenticated.
func (l LocalIdentity) Authenticate(_ context.Context, c Credentials) (Principal, error) {
	if l.Credential == nil || l.Subject == "" || c.Model != ModelL || c.InstanceID != l.InstanceID || c.Credential == "" || !l.Credential.Match(c.Credential) {
		return Principal{}, ErrUnauthenticated
	}
	p := Principal{Subject: l.Subject, Model: ModelL, InstanceID: l.InstanceID, Scopes: append([]Scope(nil), l.Grants...)}
	if err := p.Validate(); err != nil {
		return Principal{}, err
	}
	return p, nil
}

// Authorize admits an L principal of this instance for an operation on this
// instance that holds every required scope. It fails with ErrForbidden
// otherwise, and with ErrUnauthenticated once the principal has expired.
func (l LocalIdentity) Authorize(_ context.Context, p Principal, a Authorization) error {
	if l.Credential == nil || p.Model != ModelL || p.InstanceID != l.InstanceID || a.InstanceID != l.InstanceID {
		return ErrForbidden
	}
	return p.Allows(a.Scopes...)
}

// Sessions signs clients in and out of the console.
type Sessions interface {
	Login(context.Context, LoginRequest) (Session, error)
	Logout(context.Context, LogoutRequest) (SessionClosed, error)
}

// LoginRequest is an in-process input. Transport adapters decode the credential
// from a bounded POST body and never serialize it in logs or diagnostics.
type LoginRequest struct {
	Meta
	Model      AccessModel `json:"model"`
	Credential string      `json:"-"`
	Origin     string      `json:"origin"`
}

// LogoutRequest ends the session named by SessionID.
type LogoutRequest struct {
	Meta
	SessionID string `json:"session_id"`
}

// SessionClosed reports whether a logout or revocation revoked anything.
type SessionClosed struct {
	Meta
	Revoked bool `json:"revoked"`
}

// Session is a signed-in principal with its bearer and expiry.
type Session struct {
	Meta
	Principal Principal `json:"principal"`
	// Bearer is sensitive, passed only over the protected exchange response.
	// json:"-" requires an explicit transport encoder, never generic logging.
	Bearer    string    `json:"-"`
	ExpiresAt time.Time `json:"expires_at"`
}

const (
	TicketTTL        = 60 * time.Second
	ScopedSessionTTL = 15 * time.Minute
	TicketAudience   = "llm-guard-console"
)

// TicketBroker owns plugin-internal state shared by the management issuer and
// the L/S listener. Issue is mounted only on CPA management; Exchange only on
// the listener and consumes atomically. It is never a public resource handler.
type TicketBroker interface {
	Issue(context.Context, TicketIssueRequest) (Ticket, error)
	Exchange(context.Context, TicketExchangeRequest) (Session, error)
	Revoke(context.Context, RevokeRequest) (SessionClosed, error)
}

// TicketBinding ties a ticket to the audience, console instance and browser
// origin that may exchange it. Nonce is the random value the portal page
// announced for this exchange.
type TicketBinding struct {
	Audience   string `json:"audience"`
	InstanceID string `json:"instance_id"`
	Origin     string `json:"origin"`
	Nonce      string `json:"nonce"`
}

// TicketIssueRequest asks for a one-time ticket with the given binding and
// delegated scopes.
type TicketIssueRequest struct {
	Meta
	Binding TicketBinding `json:"binding"`
	Scopes  []Scope       `json:"scopes"`
}

// Ticket is an issued one-time ticket. Token is the secret the listener
// exchanges; generic JSON omits it, only TicketWire carries it.
type Ticket struct {
	Meta
	ID        string        `json:"id"`
	Token     string        `json:"-"`
	Binding   TicketBinding `json:"binding"`
	ExpiresAt time.Time     `json:"expires_at"`
}

// TicketExchangeRequest presents a ticket for exchange into a scoped session.
// Ticket is the secret token; generic JSON omits it.
type TicketExchangeRequest struct {
	Meta
	Ticket  string        `json:"-"`
	Binding TicketBinding `json:"binding"`
}

// Revoke affects this ticket or session only; AllForSubject is restricted to
// the verified management principal; the server derives its subject and instance.
// No caller-selected subject or cross-instance revocation is supported.
// Revoking TicketID also revokes any session issued from that ticket. The server
// retains this association through session expiry, including after consumption.
// AllForSubject is an explicit administrative action, never implicit UI cleanup.
type RevokeRequest struct {
	Meta
	TicketID      string `json:"ticket_id,omitempty"`
	SessionID     string `json:"session_id,omitempty"`
	AllForSubject bool   `json:"all_for_subject,omitempty"`
}

// UnimplementedTicketBroker is a TicketBroker that fails every call with
// ErrNotImplemented.
type UnimplementedTicketBroker struct{}

// Issue returns ErrNotImplemented.
func (UnimplementedTicketBroker) Issue(context.Context, TicketIssueRequest) (Ticket, error) {
	return Ticket{}, ErrNotImplemented
}

// Exchange returns ErrNotImplemented.
func (UnimplementedTicketBroker) Exchange(context.Context, TicketExchangeRequest) (Session, error) {
	return Session{}, ErrNotImplemented
}

// Revoke returns ErrNotImplemented.
func (UnimplementedTicketBroker) Revoke(context.Context, RevokeRequest) (SessionClosed, error) {
	return SessionClosed{}, ErrNotImplemented
}

var (
	_ IdentityProvider = LocalIdentity{}
	_ TicketBroker     = UnimplementedTicketBroker{}
)

// Validate rejects an empty identity, unknown model or scopes, and grants that
// skip their prerequisites (reveal and edit need read, promote needs edit).
func (p Principal) Validate() error {
	if p.Subject == "" || p.InstanceID == "" || (p.Model != ModelL && p.Model != ModelM && p.Model != ModelS) {
		return ErrUnauthenticated
	}
	has := map[Scope]bool{}
	for _, s := range p.Scopes {
		switch s {
		case ScopeRead, ScopeReveal, ScopeEdit, ScopePromote:
			has[s] = true
		default:
			return ErrUnauthenticated
		}
	}
	if !has[ScopeRead] || (has[ScopePromote] && !has[ScopeEdit]) {
		return ErrUnauthenticated
	}
	return nil
}

// Allows reports ErrForbidden unless every scope is granted, or
// ErrUnauthenticated once the principal expired.
func (p Principal) Allows(scopes ...Scope) error {
	if !p.ExpiresAt.IsZero() && !time.Now().Before(p.ExpiresAt) {
		return ErrUnauthenticated
	}
	for _, want := range scopes {
		found := false
		for _, s := range p.Scopes {
			found = found || s == want
		}
		if !found {
			return Fail(ErrForbidden, "missing scope "+string(want))
		}
	}
	return nil
}

type principalKey struct{}

// WithPrincipal is for trusted authentication middleware only. Calling it with
// an unverified browser claim is forbidden; it does not itself verify identity,
// it only refuses malformed principals.
func WithPrincipal(ctx context.Context, p Principal) (context.Context, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	p.Scopes = append([]Scope(nil), p.Scopes...)
	return context.WithValue(ctx, principalKey{}, p), nil
}

// PrincipalFromContext returns the verified principal or ErrUnauthenticated.
func PrincipalFromContext(ctx context.Context) (Principal, error) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	if !ok {
		return Principal{}, ErrUnauthenticated
	}
	p.Scopes = append([]Scope(nil), p.Scopes...)
	return p, nil
}

// ValidBrowserOrigin validates origins before they enter browser security headers.
// HTTP is permitted only for literal loopback addresses when explicitly enabled.
func ValidBrowserOrigin(origin string, allowLoopbackHTTP bool) bool {
	if strings.ContainsAny(origin, " ;,\t\r\n?#") {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.String() != origin {
		return false
	}
	host := u.Hostname()
	ip, ipErr := netip.ParseAddr(host)
	authority := host
	if ipErr == nil {
		if ip.Zone() != "" {
			return false
		}
		if ip.Is6() {
			authority = "[" + host + "]"
		}
	} else {
		for _, label := range strings.Split(host, ".") {
			if label == "" {
				return false
			}
			for _, c := range label {
				if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
					return false
				}
			}
		}
	}
	if port := u.Port(); port != "" {
		for _, c := range port {
			if c < '0' || c > '9' {
				return false
			}
		}
		authority += ":" + port
	}
	if u.Host != authority {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	err = ipErr
	return allowLoopbackHTTP && u.Scheme == "http" && err == nil && ip.Unmap().IsLoopback()
}
