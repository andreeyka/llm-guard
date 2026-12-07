package ruleset

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTokenEnvSendsBearerAndFailsClosedWhenEmpty(t *testing.T) {
	r := newRepo()
	r.publish(t, testArtifact("1.0.0", "acme_token"))
	seen := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Authorization") != "Bearer s3cret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		seen[req.URL.Path] = req.Header.Get("Authorization")
		r.ServeHTTP(w, req)
	}))
	defer srv.Close()
	sub := remoteSub(srv.URL)
	sub.TokenEnv = "LLM_GUARD_TEST_RULES_TOKEN"
	if err := sub.Validate(); err != nil {
		t.Fatal(err)
	}

	t.Setenv("LLM_GUARD_TEST_RULES_TOKEN", "")
	if _, err := newManager(t, t.TempDir()).Load(context.Background(), []Subscription{sub}); !errors.Is(err, ErrMissingToken) {
		t.Fatalf("empty token: err = %v, want ErrMissingToken", err)
	}

	t.Setenv("LLM_GUARD_TEST_RULES_TOKEN", "s3cret")
	if _, err := newManager(t, t.TempDir()).Load(context.Background(), []Subscription{sub}); err != nil {
		t.Fatal(err)
	}
	if seen["/acme.yaml"] == "" {
		t.Fatalf("token not sent on YAML artifact: %v", seen)
	}

	local := Subscription{ID: "x", Type: SourceLocal, Path: "x.yaml", TokenEnv: "T"}
	if local.Validate() == nil {
		t.Fatal("a local subscription accepted token_env")
	}
	bad := sub
	bad.TokenEnv = "not a name"
	if bad.Validate() == nil {
		t.Fatal("an invalid token_env was accepted")
	}
}

// Hosts log rule-set errors, the cache keeps the last one and the portal
// shows it. A token pasted into token_env instead of the variable name, or
// carried in a URL, must stay out of all three. GitHub tokens are valid
// environment variable names, so Validate cannot catch them.
func TestFetchErrorsOmitTokens(t *testing.T) {
	ctx := context.Background()
	// Built at run time so the source holds no token-shaped literal.
	for _, token := range []string{
		"ghp_" + strings.Repeat("A1b2C3", 6),
		"github_pat_" + strings.Repeat("Z9y8X7w6V5", 8) + "_q",
	} {
		sub := remoteSub("https://rules.example")
		sub.TokenEnv = token
		if err := sub.Validate(); err != nil {
			t.Fatalf("a GitHub token is a valid variable name: %v", err)
		}
		m := newManager(t, t.TempDir())
		want := `rule-set "acme-secrets": no valid rule-set available (fail-closed): ` + ErrMissingToken.Error()
		if _, err := m.Load(ctx, []Subscription{sub}); !errors.Is(err, ErrMissingToken) || err.Error() != want {
			t.Errorf("load: %v", err)
		}
		if idx, err := m.Status(sub.ID); err != nil || idx.LastError != ErrMissingToken.Error() {
			t.Errorf("cached last error after load: %q, %v", idx.LastError, err)
		}
		if _, err := m.CheckUpdate(ctx, sub); !errors.Is(err, ErrMissingToken) || err.Error() != `rule-set "acme-secrets": `+ErrMissingToken.Error() {
			t.Errorf("check: %v", err)
		}
		if idx, err := m.Status(sub.ID); err != nil || idx.LastError != ErrMissingToken.Error() {
			t.Errorf("cached last error after check: %q, %v", idx.LastError, err)
		}
		if _, err := m.FetchManifest(ctx, "https://rules.example/manifest.yaml", token); err != ErrMissingToken {
			t.Errorf("manifest: %v", err)
		}
	}

	// A transport error quotes the request URL, the target of a redirect
	// included: its user info, query and fragment must not follow.
	dead := httptest.NewServer(newRepo())
	dead.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := strings.Replace(dead.URL, "://", "://user-s3cr3t@", 1) + r.URL.Path + "?token=query-s3cr3t#frag-s3cr3t"
		http.Redirect(w, r, target, http.StatusFound)
	}))
	defer redirect.Close()
	for _, base := range []string{dead.URL, redirect.URL} {
		m := newManager(t, t.TempDir())
		sub := remoteSub(base)
		sub.URL += "?token=query-s3cr3t#frag-s3cr3t"
		_, loadErr := m.Load(ctx, []Subscription{sub})
		idx, _ := m.Status(sub.ID)
		_, manifestErr := m.FetchManifest(ctx, base+"/manifest.yaml?token=query-s3cr3t#frag-s3cr3t", "")
		for name, got := range map[string]string{"load": fmt.Sprint(loadErr), "cached last error": idx.LastError, "manifest": fmt.Sprint(manifestErr)} {
			if !strings.Contains(got, strings.TrimPrefix(dead.URL, "http://")) || strings.Contains(got, "s3cr3t") {
				t.Errorf("%s via %s: %s", name, base, got)
			}
		}
	}
}
