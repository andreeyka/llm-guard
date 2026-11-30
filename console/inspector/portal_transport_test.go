package inspector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/console"
)

func TestPortalOnlyExposesAuthorizedContract(t *testing.T) {
	f := newServiceFixture(t)
	cfg := DefaultTransport()
	cfg.InstanceID = instance
	h := NewHandler(WithCatalog(f.store, f.manager), nil, WithTransport(cfg))
	call := func(path string, scopes ...console.Scope) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		if len(scopes) > 0 {
			ctx, _ := console.WithPrincipal(context.Background(), console.Principal{Subject: "test", Model: console.ModelS, InstanceID: instance, Scopes: scopes})
			r = r.WithContext(ctx)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := call("/api/v1/flow?schema=1&instance_id=" + instance + "&flow=masked"); w.Code != 401 {
		t.Fatal("anonymous", w.Code)
	}
	for _, path := range []string{"/api/v1/flows/masked", "/api/v1/rules/email/source", "/api/v1/flows/masked/bodies/original_request"} {
		if w := call(path, console.ScopeRead, console.ScopeReveal); w.Code != 404 {
			t.Fatal("legacy route remains", path, w.Code)
		}
	}
	path := "/api/v1/flow-body?schema=1&instance_id=" + instance + "&flow=masked&kind=original_request"
	if w := call(path, console.ScopeRead); w.Code != 200 || strings.Contains(w.Body.String(), "ada@lab.test") {
		t.Fatal("original leaked", w.Code, w.Body.String())
	}
	if w := call(path+"&reveal=true", console.ScopeRead); w.Code != 403 {
		t.Fatal("reveal scope", w.Code)
	}
	if w := call(path+"&reveal=true", console.ScopeRead, console.ScopeReveal); w.Code != 200 || !strings.Contains(w.Body.String(), "ada@lab.test") {
		t.Fatal("reveal missing", w.Code, w.Body.String())
	}
	if w := call("/"); w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("shell", w.Code)
	}
}
