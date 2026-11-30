// Package portal delivers the console through listener L, CPA management M,
// and single-use tickets S. It has no dependency on the CPA SDK or its host.
package portal

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"sync"
	"time"

	"github.com/andreeyka/llm-guard/console"
)

type BrokerConfig struct {
	InstanceID string
	Origin     string
	Grants     []console.Scope
	Capacity   int
	Now        func() time.Time
}

type grant struct {
	id             string
	hash           [32]byte
	binding        console.TicketBinding
	principal      console.Principal
	expires        time.Time
	sessionHash    [32]byte
	sessionID      string
	sessionExpires time.Time
	consumed       bool
}

// Broker owns a bounded in-memory grant store. Raw tokens are returned once;
// only SHA-256 digests remain. A consumed ticket retains its session linkage.
type Broker struct {
	mu       sync.Mutex
	cfg      BrokerConfig
	grants   map[string]*grant
	sessions map[[32]byte]*grant
	enabled  bool
}

func NewBroker(c BrokerConfig) (*Broker, error) {
	if !validOrigin(c.Origin) || c.InstanceID == "" {
		return nil, console.ErrInvalid
	}
	p := console.Principal{Subject: "configuration", Model: console.ModelS, InstanceID: c.InstanceID, Scopes: c.Grants}
	if err := p.Validate(); err != nil {
		return nil, console.ErrInvalid
	}
	c.Grants = append([]console.Scope(nil), c.Grants...)
	if c.Capacity <= 0 {
		c.Capacity = 1024
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return &Broker{cfg: c, grants: make(map[string]*grant), sessions: make(map[[32]byte]*grant), enabled: true}, nil
}

func validOrigin(origin string) bool {
	u, err := url.Parse(origin)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == "" && u.String() == origin
}

func randomToken() string { return base64.RawURLEncoding.EncodeToString(randomBytes()) }
func randomBytes() []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}
func validNonce(s string) bool {
	b, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(b) == 32 && base64.RawURLEncoding.EncodeToString(b) == s
}
func (b *Broker) meta() console.Meta { return console.Meta{Schema: 1, InstanceID: b.cfg.InstanceID} }
func (b *Broker) binding(v console.TicketBinding) bool {
	return v.Audience == console.TicketAudience && v.InstanceID == b.cfg.InstanceID && v.Origin == b.cfg.Origin && validNonce(v.Nonce)
}

func (b *Broker) Issue(ctx context.Context, q console.TicketIssueRequest) (console.Ticket, error) {
	if err := console.CheckMeta(q.Meta, b.cfg.InstanceID); err != nil {
		return console.Ticket{}, err
	}
	p, err := console.PrincipalFromContext(ctx)
	if err != nil || p.Model != console.ModelM || p.InstanceID != b.cfg.InstanceID {
		return console.Ticket{}, console.ErrUnauthenticated
	}
	if !b.binding(q.Binding) {
		return console.Ticket{}, console.ErrInvalid
	}
	scoped := console.Principal{Subject: p.Subject, InstanceID: p.InstanceID, Model: console.ModelS, Scopes: append([]console.Scope(nil), q.Scopes...)}
	if err = scoped.Validate(); err != nil {
		return console.Ticket{}, console.ErrInvalid
	}
	if err = p.Allows(q.Scopes...); err != nil {
		return console.Ticket{}, err
	}
	allowed := console.Principal{Scopes: b.cfg.Grants}
	if err = allowed.Allows(q.Scopes...); err != nil {
		return console.Ticket{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.cfg.Now()
	b.prune(now)
	if !b.enabled {
		return console.Ticket{}, console.ErrUnavailable
	}
	if len(b.grants) >= b.cfg.Capacity {
		return console.Ticket{}, console.ErrBudget
	}
	token, id := randomToken(), randomToken()
	expires := now.Add(console.TicketTTL)
	b.grants[id] = &grant{id: id, hash: sha256.Sum256([]byte(token)), binding: q.Binding, principal: scoped, expires: expires}
	return console.Ticket{Meta: b.meta(), ID: id, Token: token, Binding: q.Binding, ExpiresAt: expires}, nil
}

func (b *Broker) Exchange(_ context.Context, q console.TicketExchangeRequest) (console.Session, error) {
	if err := console.CheckMeta(q.Meta, b.cfg.InstanceID); err != nil {
		return console.Session{}, err
	}
	if !b.binding(q.Binding) || !validNonce(q.Ticket) {
		return console.Session{}, console.ErrUnauthenticated
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.cfg.Now()
	b.prune(now)
	if !b.enabled {
		return console.Session{}, console.ErrUnauthenticated
	}
	hash := sha256.Sum256([]byte(q.Ticket))
	for _, g := range b.grants {
		if g.hash != hash || g.binding != q.Binding || g.consumed || !now.Before(g.expires) {
			continue
		}
		token := randomToken()
		g.consumed = true
		g.sessionHash = sha256.Sum256([]byte(token))
		g.sessionID = randomToken()
		g.sessionExpires = now.Add(console.ScopedSessionTTL)
		g.principal.SessionID = g.sessionID
		g.principal.ExpiresAt = g.sessionExpires
		b.sessions[g.sessionHash] = g
		p := g.principal
		p.Scopes = append([]console.Scope(nil), p.Scopes...)
		return console.Session{Meta: b.meta(), Principal: p, Bearer: token, ExpiresAt: g.sessionExpires}, nil
	}
	return console.Session{}, console.ErrUnauthenticated
}

func (b *Broker) Authenticate(_ context.Context, c console.Credentials) (console.Principal, error) {
	if c.Model != console.ModelS || c.InstanceID != b.cfg.InstanceID || (c.Origin != "" && c.Origin != b.cfg.Origin) || !validNonce(c.Session) {
		return console.Principal{}, console.ErrUnauthenticated
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	g := b.sessions[sha256.Sum256([]byte(c.Session))]
	if !b.enabled || g == nil || !b.cfg.Now().Before(g.sessionExpires) {
		return console.Principal{}, console.ErrUnauthenticated
	}
	p := g.principal
	p.Scopes = append([]console.Scope(nil), p.Scopes...)
	return p, nil
}

func (b *Broker) Authorize(_ context.Context, p console.Principal, a console.Authorization) error {
	if p.Model != console.ModelS || p.InstanceID != b.cfg.InstanceID || a.InstanceID != b.cfg.InstanceID {
		return console.ErrForbidden
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, g := range b.sessions {
		if b.enabled && g.sessionID == p.SessionID && g.principal.Subject == p.Subject && b.cfg.Now().Before(g.sessionExpires) {
			return g.principal.Allows(a.Scopes...)
		}
	}
	return console.ErrUnauthenticated
}

func (b *Broker) Revoke(ctx context.Context, q console.RevokeRequest) (console.SessionClosed, error) {
	if err := console.CheckMeta(q.Meta, b.cfg.InstanceID); err != nil {
		return console.SessionClosed{}, err
	}
	n := 0
	if q.TicketID != "" {
		n++
	}
	if q.SessionID != "" {
		n++
	}
	if q.AllForSubject {
		n++
	}
	if n != 1 {
		return console.SessionClosed{}, console.ErrInvalid
	}
	p, err := console.PrincipalFromContext(ctx)
	if err != nil || p.InstanceID != b.cfg.InstanceID || (p.Model != console.ModelM && p.Model != console.ModelS) {
		return console.SessionClosed{}, console.ErrUnauthenticated
	}
	if err = p.Allows(console.ScopeRead); err != nil {
		return console.SessionClosed{}, err
	}
	if q.AllForSubject && p.Model != console.ModelM {
		return console.SessionClosed{}, console.ErrForbidden
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, g := range b.grants {
		if q.AllForSubject && g.principal.Subject != p.Subject {
			continue
		}
		if !(q.AllForSubject || q.TicketID == id || (q.SessionID != "" && q.SessionID == g.sessionID)) {
			continue
		}
		if g.principal.Subject != p.Subject || (p.Model == console.ModelS && p.SessionID != g.sessionID) {
			return console.SessionClosed{}, console.ErrForbidden
		}
		delete(b.sessions, g.sessionHash)
		delete(b.grants, id)
	}
	return console.SessionClosed{Meta: b.meta(), Revoked: true}, nil
}

func (b *Broker) prune(now time.Time) {
	for id, g := range b.grants {
		until := g.expires
		if g.sessionExpires.After(until) {
			until = g.sessionExpires
		}
		if !now.Before(until) {
			delete(b.sessions, g.sessionHash)
			delete(b.grants, id)
		}
	}
}

// SetEnabled revokes outstanding credentials when the enabled state changes.
// Call on disable, quiesce, restart or a change to management grants.
func (b *Broker) SetEnabled(enabled bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.enabled == enabled {
		return
	}
	clear(b.grants)
	clear(b.sessions)
	b.enabled = enabled
}

var _ console.TicketBroker = (*Broker)(nil)
var _ console.IdentityProvider = (*Broker)(nil)
