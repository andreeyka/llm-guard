package ruleset

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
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
