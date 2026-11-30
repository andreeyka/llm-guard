package portal

import (
	"context"
	"encoding/base64"
	"errors"
	"github.com/andreeyka/llm-guard/console"
	"sync"
	"testing"
	"time"
)

func fixture(t *testing.T) (*Broker, context.Context, console.TicketIssueRequest, *time.Time) {
	t.Helper()
	now := time.Now()
	b, err := NewBroker(BrokerConfig{InstanceID: "one", Origin: "https://listener.test", Grants: []console.Scope{console.ScopeRead, console.ScopeReveal}, Capacity: 16, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ctx, _ := console.WithPrincipal(context.Background(), console.Principal{Subject: "admin", Model: console.ModelM, InstanceID: "one", Scopes: []console.Scope{console.ScopeRead, console.ScopeReveal}})
	q := console.TicketIssueRequest{Meta: console.Meta{Schema: 1, InstanceID: "one"}, Binding: console.TicketBinding{Audience: console.TicketAudience, InstanceID: "one", Origin: "https://listener.test", Nonce: base64.RawURLEncoding.EncodeToString(make([]byte, 32))}, Scopes: []console.Scope{console.ScopeRead}}
	return b, ctx, q, &now
}

func TestTicketConsumeRevokeAndExpiry(t *testing.T) {
	b, ctx, q, now := fixture(t)
	ticket, err := b.Issue(ctx, q)
	if err != nil {
		t.Fatal(err)
	}
	exchange := console.TicketExchangeRequest{Meta: q.Meta, Ticket: ticket.Token, Binding: q.Binding}
	session, err := b.Exchange(ctx, exchange)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = b.Exchange(ctx, exchange); !errors.Is(err, console.ErrUnauthenticated) {
		t.Fatal("ticket reused", err)
	}
	*now = now.Add(2 * time.Minute)
	if _, err = b.Authenticate(context.Background(), console.Credentials{Model: console.ModelS, InstanceID: "one", Origin: q.Binding.Origin, Session: session.Bearer}); err != nil {
		t.Fatal(err)
	}
	if _, err = b.Revoke(ctx, console.RevokeRequest{Meta: q.Meta, TicketID: ticket.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err = b.Authenticate(context.Background(), console.Credentials{Model: console.ModelS, InstanceID: "one", Origin: q.Binding.Origin, Session: session.Bearer}); !errors.Is(err, console.ErrUnauthenticated) {
		t.Fatal("cascade lost after ticket expiry", err)
	}
	ticket, _ = b.Issue(ctx, q)
	exchange.Ticket = ticket.Token
	*now = now.Add(console.TicketTTL)
	if _, err = b.Exchange(ctx, exchange); !errors.Is(err, console.ErrUnauthenticated) {
		t.Fatal("expired ticket", err)
	}
}

func TestConcurrentExchangeOneWinner(t *testing.T) {
	b, ctx, q, _ := fixture(t)
	ticket, _ := b.Issue(ctx, q)
	var wg sync.WaitGroup
	results := make(chan error, 32)
	for range 32 {
		wg.Go(func() {
			_, err := b.Exchange(ctx, console.TicketExchangeRequest{Meta: q.Meta, Ticket: ticket.Token, Binding: q.Binding})
			results <- err
		})
	}
	wg.Wait()
	close(results)
	wins := 0
	for err := range results {
		if err == nil {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("winners %d", wins)
	}
}

func TestBrokerRejectsAuthorityAndBinding(t *testing.T) {
	b, ctx, q, now := fixture(t)
	if _, err := b.Issue(context.Background(), q); err == nil {
		t.Fatal("anonymous issue")
	}
	q.Scopes = append(q.Scopes, console.ScopeEdit)
	if _, err := b.Issue(ctx, q); err == nil {
		t.Fatal("grant escalation")
	}
	q.Scopes = q.Scopes[:1]
	ticket, _ := b.Issue(ctx, q)
	bad := q.Binding
	bad.Origin = "https://evil.test"
	if _, err := b.Exchange(ctx, console.TicketExchangeRequest{Meta: q.Meta, Ticket: ticket.Token, Binding: bad}); err == nil {
		t.Fatal("binding")
	}
	session, err := b.Exchange(ctx, console.TicketExchangeRequest{Meta: q.Meta, Ticket: ticket.Token, Binding: q.Binding})
	if err != nil {
		t.Fatal(err)
	}
	*now = now.Add(console.ScopedSessionTTL)
	if _, err = b.Authenticate(ctx, console.Credentials{Model: console.ModelS, InstanceID: "one", Session: session.Bearer}); err == nil {
		t.Fatal("expired session")
	}
}

func TestRevokeIsolationCapacityAndDisable(t *testing.T) {
	b, ctx, q, _ := fixture(t)
	b.cfg.Capacity = 2
	first, _ := b.Issue(ctx, q)
	other, _ := console.WithPrincipal(context.Background(), console.Principal{Subject: "other", Model: console.ModelM, InstanceID: "one", Scopes: []console.Scope{console.ScopeRead}})
	second, _ := b.Issue(other, q)
	if _, err := b.Issue(ctx, q); !errors.Is(err, console.ErrBudget) {
		t.Fatal("unbounded store", err)
	}
	if _, err := b.Revoke(other, console.RevokeRequest{Meta: q.Meta, TicketID: first.ID}); !errors.Is(err, console.ErrForbidden) {
		t.Fatal("foreign revoke", err)
	}
	if _, err := b.Revoke(ctx, console.RevokeRequest{Meta: q.Meta, AllForSubject: true}); err != nil {
		t.Fatal("all_for_subject touched foreign grant", err)
	}
	if _, err := b.Exchange(ctx, console.TicketExchangeRequest{Meta: q.Meta, Binding: q.Binding, Ticket: second.Token}); err != nil {
		t.Fatal("foreign grant revoked", err)
	}
	b.SetEnabled(false)
	if _, err := b.Issue(ctx, q); err == nil {
		t.Fatal("disabled issuer")
	}
	b.SetEnabled(true)
	if _, err := b.Exchange(ctx, console.TicketExchangeRequest{Meta: q.Meta, Binding: q.Binding, Ticket: second.Token}); err == nil {
		t.Fatal("grant survived disable")
	}
}

func TestRevokeRacesExchange(t *testing.T) {
	for range 50 {
		b, ctx, q, _ := fixture(t)
		ticket, _ := b.Issue(ctx, q)
		result := make(chan console.Session, 1)
		go func() {
			s, _ := b.Exchange(ctx, console.TicketExchangeRequest{Meta: q.Meta, Ticket: ticket.Token, Binding: q.Binding})
			result <- s
		}()
		if _, err := b.Revoke(ctx, console.RevokeRequest{Meta: q.Meta, TicketID: ticket.ID}); err != nil {
			t.Fatal(err)
		}
		s := <-result
		if s.Bearer != "" {
			if _, err := b.Authenticate(ctx, console.Credentials{Model: console.ModelS, InstanceID: "one", Session: s.Bearer}); err == nil {
				t.Fatal("revocation raced past session creation")
			}
		}
	}
}

func TestRepeatedEnablePreservesSession(t *testing.T) {
	b, ctx, q, _ := fixture(t)
	ticket, err := b.Issue(ctx, q)
	if err != nil {
		t.Fatal(err)
	}
	session, err := b.Exchange(ctx, console.TicketExchangeRequest{Meta: q.Meta, Ticket: ticket.Token, Binding: q.Binding})
	if err != nil {
		t.Fatal(err)
	}
	b.SetEnabled(true)
	credentials := console.Credentials{Model: console.ModelS, InstanceID: "one", Origin: q.Binding.Origin, Session: session.Bearer}
	if _, err = b.Authenticate(ctx, credentials); err != nil {
		t.Fatal("confirmation revoked session", err)
	}
	b.SetEnabled(false)
	b.SetEnabled(true)
	if _, err = b.Authenticate(ctx, credentials); err == nil {
		t.Fatal("disabled session resurrected")
	}
}
