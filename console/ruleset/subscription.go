package ruleset

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// SourceType selects where a subscription reads its YAML rules.
type SourceType string

// Source types.
const (
	SourceRemote SourceType = "remote"
	SourceLocal  SourceType = "local"
)

// Subscription is one configured rule-set source: either a remote YAML file
// fetched over HTTPS (optionally authenticated via TokenEnv) or a local YAML
// file / directory of YAML files.
type Subscription struct {
	ID   string     `json:"id" yaml:"id"`
	Type SourceType `json:"type" yaml:"type"`
	URL  string     `json:"url,omitempty" yaml:"url,omitempty"`
	Path string     `json:"path,omitempty" yaml:"path,omitempty"`
	// TokenEnv names an environment variable holding a bearer token sent
	// with every remote request of this subscription (private git repositories).
	// When set, an empty variable fails the fetch closed.
	TokenEnv       string        `json:"token_env,omitempty" yaml:"token_env,omitempty"`
	UpdateInterval time.Duration `json:"update_interval,omitempty" yaml:"update_interval,omitempty"` // 0 = manual only
	AutoApply      bool          `json:"auto_apply,omitempty" yaml:"auto_apply,omitempty"`
	Enabled        bool          `json:"enabled" yaml:"enabled"`
}

var tokenEnvPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// ErrMissingToken reports a TokenEnv whose environment variable is empty.
var ErrMissingToken = errors.New("rule-set token is missing: the variable named in token_env is unset or empty")

// bearerToken resolves TokenEnv: "" without one, ErrMissingToken when it is
// set but the variable is empty. The error does not repeat the name: a
// GitHub token pasted into token_env is a valid variable name, and hosts log
// the error.
func bearerToken(tokenEnv string) (string, error) {
	if tokenEnv == "" {
		return "", nil
	}
	token := strings.TrimSpace(os.Getenv(tokenEnv))
	if token == "" {
		return "", ErrMissingToken
	}
	return token, nil
}

// ErrInvalidSubscription marks every subscription validation failure.
var ErrInvalidSubscription = errors.New("invalid rule-set subscription")

// Validate checks one subscription. Errors name the subscription and the
// field but never the field's value: hosts log them, and a token pasted
// into token_env or a URL must not land in a log.
func (s Subscription) Validate() error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w %q: %s", ErrInvalidSubscription, s.ID, fmt.Sprintf(format, args...))
	}
	if !idPattern.MatchString(s.ID) {
		// Not even the ID is repeated when it is invalid: it can be a pasted token.
		return fmt.Errorf("%w: id must match %s", ErrInvalidSubscription, idPattern)
	}
	switch s.Type {
	case SourceRemote:
		if s.Path != "" {
			return bad("a remote subscription has no path")
		}
		if err := validHTTPURL(s.URL); err != nil {
			return bad("url: %v", err)
		}
	case SourceLocal:
		if s.URL != "" {
			return bad("a local subscription has no url")
		}
		if s.TokenEnv != "" {
			return bad("a local subscription has no token_env")
		}
		if strings.TrimSpace(s.Path) == "" {
			return bad("path is required")
		}
	default:
		return bad("type must be remote or local")
	}
	if s.TokenEnv != "" && !tokenEnvPattern.MatchString(s.TokenEnv) {
		return bad("token_env must name the environment variable that holds the token")
	}
	if s.UpdateInterval < 0 {
		return bad("update_interval is negative")
	}
	return nil
}

// ValidateSubscriptions validates every subscription and their ID uniqueness.
func ValidateSubscriptions(subs []Subscription) error {
	seen := make(map[string]bool, len(subs))
	for _, s := range subs {
		if err := s.Validate(); err != nil {
			return err
		}
		if seen[s.ID] {
			return fmt.Errorf("%w %q: duplicate id", ErrInvalidSubscription, s.ID)
		}
		seen[s.ID] = true
	}
	return nil
}

func validHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	switch {
	case raw == "":
		return errors.New("is required")
	case err != nil:
		return errors.New("is not a valid URL")
	case u.Scheme != "https" && u.Scheme != "http":
		return errors.New("scheme must be http or https")
	case u.Host == "":
		return errors.New("host is missing")
	case u.User != nil:
		return errors.New("credentials in the url are not allowed")
	}
	return nil
}
