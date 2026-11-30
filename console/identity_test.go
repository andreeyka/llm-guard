package console_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	c "github.com/andreeyka/llm-guard/console"
)

type exactKey string

func (k exactKey) Match(s string) bool { return s == string(k) }

func TestLocalIdentityAndPrincipalContext(t *testing.T) {
	ctx := context.Background()
	id := c.LocalIdentity{Credential: exactKey("secret"), Subject: "local-admin", InstanceID: "proxy", Grants: []c.Scope{c.ScopeRead, c.ScopeEdit}}
	for _, cred := range []c.Credentials{
		{Model: c.ModelL, Credential: "wrong", InstanceID: "proxy"},
		{Model: c.ModelM, Credential: "secret", InstanceID: "proxy"},
		{Model: c.ModelL, Credential: "secret", InstanceID: "other"},
		{Model: c.ModelL, InstanceID: "proxy"},
	} {
		if _, err := id.Authenticate(ctx, cred); !errors.Is(err, c.ErrUnauthenticated) {
			t.Fatalf("%+v authenticated: %v", cred, err)
		}
	}
	p, err := id.Authenticate(ctx, c.Credentials{Model: c.ModelL, Credential: "secret", InstanceID: "proxy"})
	if err != nil || p.Subject != "local-admin" || p.Model != c.ModelL {
		t.Fatal(p, err)
	}
	if err := id.Authorize(ctx, p, c.Authorization{InstanceID: "proxy", Scopes: []c.Scope{c.ScopeRead, c.ScopeEdit}}); err != nil {
		t.Fatal(err)
	}
	if err := id.Authorize(ctx, p, c.Authorization{InstanceID: "proxy", Scopes: []c.Scope{c.ScopeReveal}}); !errors.Is(err, c.ErrForbidden) {
		t.Fatal("reveal granted without the scope", err)
	}
	if err := id.Authorize(ctx, p, c.Authorization{InstanceID: "other", Scopes: []c.Scope{c.ScopeRead}}); !errors.Is(err, c.ErrForbidden) {
		t.Fatal("cross-instance authorization", err)
	}
	ctx, err = c.WithPrincipal(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.PrincipalFromContext(ctx)
	if err != nil || got.Subject != p.Subject {
		t.Fatal(got, err)
	}
	got.Scopes[0] = c.ScopePromote
	if again, _ := c.PrincipalFromContext(ctx); again.Scopes[0] != c.ScopeRead {
		t.Fatal("principal scopes are shared with callers")
	}
	for _, bad := range []c.Principal{
		{Subject: "x", Model: c.ModelL, InstanceID: "i", Scopes: []c.Scope{c.ScopeEdit}},
		{Subject: "x", Model: c.ModelL, InstanceID: "i", Scopes: []c.Scope{c.ScopeRead, c.ScopePromote}},
		{Subject: "x", Model: "Z", InstanceID: "i", Scopes: []c.Scope{c.ScopeRead}},
		{Subject: "x", Model: c.ModelL, InstanceID: "i", Scopes: []c.Scope{c.ScopeRead, "admin"}},
	} {
		if _, err := c.WithPrincipal(context.Background(), bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	expired := p
	expired.ExpiresAt = time.Now().Add(-time.Second)
	if err := expired.Allows(c.ScopeRead); !errors.Is(err, c.ErrUnauthenticated) {
		t.Fatal("expired principal allowed", err)
	}
}

func TestProblemMapping(t *testing.T) {
	for err, want := range map[error]int{
		c.ErrNotImplemented: http.StatusNotImplemented, c.ErrUnsupportedSchema: 400, c.ErrInvalid: 400,
		c.ErrUnauthenticated: 401, c.ErrForbidden: 403, c.ErrNotFound: 404, c.ErrConflict: 409,
		c.ErrBudget: 422, c.ErrUnavailable: 503, context.DeadlineExceeded: 504, errors.New("disk path /secret"): 503,
	} {
		p, status := c.ProblemFor(err)
		if status != want || p.Code == "" {
			t.Errorf("%v: %d %+v", err, status, p)
		}
		if p.Message == "disk path /secret" {
			t.Error("internal error text leaked")
		}
	}
	p, _ := c.ProblemFor(&c.ServiceError{Kind: c.ErrConflict, Message: "stale", Rule: "email"})
	if p.Code != c.CodeConflict || p.Message != "stale" || p.Rule != "email" || p.Retryable {
		t.Fatal(p)
	}
	if err := c.CheckMeta(c.Meta{}, "i"); !errors.Is(err, c.ErrUnsupportedSchema) {
		t.Fatal(err)
	}
	if err := c.CheckMeta(c.Meta{Schema: c.SchemaV1, InstanceID: "j"}, "i"); !errors.Is(err, c.ErrForbidden) {
		t.Fatal(err)
	}
}
