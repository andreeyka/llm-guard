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

// SourceType selects where a subscription reads its artifact.
type SourceType string

// Source types.
const (
	SourceRemote SourceType = "remote"
	SourceLocal  SourceType = "local"
)

// Subscription is one configured rule-set source.
type Subscription struct {
	ID        string     `json:"id" yaml:"id"`
	Type      SourceType `json:"type" yaml:"type"`
	URL       string     `json:"url,omitempty" yaml:"url,omitempty"`
	SigURL    string     `json:"sig_url,omitempty" yaml:"sig_url,omitempty"` // default: URL + ".sig"
	Path      string     `json:"path,omitempty" yaml:"path,omitempty"`
	PublicKey string     `json:"public_key,omitempty" yaml:"public_key,omitempty"`
	// TokenEnv names an environment variable holding a bearer token sent
	// with every remote request of this subscription (private repositories).
	// When set, an empty variable fails the fetch closed.
	TokenEnv         string        `json:"token_env,omitempty" yaml:"token_env,omitempty"`
	InsecureUnsigned bool          `json:"insecure_unsigned,omitempty" yaml:"insecure_unsigned,omitempty"`
	UpdateInterval   time.Duration `json:"update_interval,omitempty" yaml:"update_interval,omitempty"` // 0 = manual only
	AutoApply        bool          `json:"auto_apply,omitempty" yaml:"auto_apply,omitempty"`
	Enabled          bool          `json:"enabled" yaml:"enabled"`
}

var tokenEnvPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// ErrMissingToken reports a TokenEnv whose environment variable is empty.
var ErrMissingToken = errors.New("rule-set token environment variable is empty")

// bearerToken resolves TokenEnv: "" without one, an error when it is set
// but the variable is empty.
func bearerToken(tokenEnv string) (string, error) {
	if tokenEnv == "" {
		return "", nil
	}
	token := strings.TrimSpace(os.Getenv(tokenEnv))
	if token == "" {
		return "", fmt.Errorf("%w: %s", ErrMissingToken, tokenEnv)
	}
	return token, nil
}

// ErrInvalidSubscription marks every subscription validation failure.
var ErrInvalidSubscription = errors.New("invalid rule-set subscription")

// Validate checks one subscription. Signature verification is mandatory
// unless InsecureUnsigned is set, so a PublicKey is required otherwise.
func (s Subscription) Validate() error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w %q: %s", ErrInvalidSubscription, s.ID, fmt.Sprintf(format, args...))
	}
	if !idPattern.MatchString(s.ID) {
		return bad("id must match %s", idPattern)
	}
	switch s.Type {
	case SourceRemote:
		if s.Path != "" {
			return bad("a remote subscription has no path")
		}
		if err := validHTTPURL(s.URL); err != nil {
			return bad("url: %v", err)
		}
		if s.SigURL != "" {
			if err := validHTTPURL(s.SigURL); err != nil {
				return bad("sig_url: %v", err)
			}
		}
	case SourceLocal:
		if s.URL != "" || s.SigURL != "" {
			return bad("a local subscription has no url or sig_url")
		}
		if s.TokenEnv != "" {
			return bad("a local subscription has no token_env")
		}
		if strings.TrimSpace(s.Path) == "" {
			return bad("path is required")
		}
	default:
		return bad("type %q is not remote or local", s.Type)
	}
	if s.PublicKey != "" {
		if _, err := ParsePublicKey(s.PublicKey); err != nil {
			return bad("%v", err)
		}
	} else if !s.InsecureUnsigned {
		return bad("public_key is required unless insecure_unsigned is set")
	}
	if s.TokenEnv != "" && !tokenEnvPattern.MatchString(s.TokenEnv) {
		return bad("token_env %q is not an environment variable name", s.TokenEnv)
	}
	if s.UpdateInterval < 0 {
		return bad("update_interval is negative")
	}
	return nil
}

// signatureURL is SigURL, or URL + ".sig" when SigURL is empty.
func (s Subscription) signatureURL() string {
	if s.SigURL != "" {
		return s.SigURL
	}
	return s.URL + ".sig"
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
		return err
	case u.Scheme != "https" && u.Scheme != "http":
		return fmt.Errorf("scheme %q is not http or https", u.Scheme)
	case u.Host == "":
		return errors.New("host is missing")
	case u.User != nil:
		return errors.New("credentials in the url are not allowed")
	}
	return nil
}
