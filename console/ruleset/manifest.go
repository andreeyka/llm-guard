package ruleset

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Manifest is the `manifest.yaml` (or `manifest.json`) catalog of a rule-set
// repository.
type Manifest struct {
	Format    int             `json:"format" yaml:"format"`
	UpdatedAt string          `json:"updated_at,omitempty" yaml:"updated_at,omitempty"`
	RuleSets  []ManifestEntry `json:"rulesets" yaml:"rulesets"`
}

// ManifestEntry describes one published YAML rule-set. URL is absolute after
// FetchManifest resolves it against the manifest URL.
type ManifestEntry struct {
	ID             string `json:"id" yaml:"id"`
	Name           string `json:"name" yaml:"name"`
	Version        string `json:"version" yaml:"version"`
	Description    string `json:"description,omitempty" yaml:"description,omitempty"`
	URL            string `json:"url" yaml:"url"`
	SHA256         string `json:"sha256,omitempty" yaml:"sha256,omitempty"`
	RuleCount      int    `json:"rule_count,omitempty" yaml:"rule_count,omitempty"`
	DefaultEnabled bool   `json:"default_enabled,omitempty" yaml:"default_enabled,omitempty"`
}

// ErrInvalidManifest marks every manifest decoding or validation failure.
var ErrInvalidManifest = errors.New("invalid rule-set manifest")

// DecodeManifest strictly reads and validates a YAML (or JSON) manifest.
func DecodeManifest(data []byte) (Manifest, error) {
	if len(data) > MaxManifestBytes {
		return Manifest{}, fmt.Errorf("%w: exceeds %d bytes", ErrInvalidManifest, MaxManifestBytes)
	}
	if !utf8.Valid(data) {
		return Manifest{}, fmt.Errorf("%w: manifest is not valid UTF-8", ErrInvalidManifest)
	}
	var m Manifest
	if err := strictYAML(data, &m); err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	return m, m.Validate()
}

func strictYAML(data []byte, out any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing YAML document")
		}
		return err
	}
	return nil
}

// Validate checks the manifest envelope and its entries.
func (m Manifest) Validate() error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrInvalidManifest, fmt.Sprintf(format, args...))
	}
	if m.Format != FormatVersion {
		return bad("format %d is not supported (want %d)", m.Format, FormatVersion)
	}
	if m.UpdatedAt != "" {
		if _, err := time.Parse(time.RFC3339, m.UpdatedAt); err != nil {
			return bad("updated_at is not RFC 3339")
		}
	}
	if m.RuleSets == nil {
		return bad("rulesets is missing")
	}
	seen := map[string]bool{}
	for i, e := range m.RuleSets {
		switch {
		case !idPattern.MatchString(e.ID):
			return bad("rulesets[%d].id %q must match %s", i, e.ID, idPattern)
		case seen[e.ID]:
			return bad("rulesets[%d].id %q is duplicated", i, e.ID)
		case strings.TrimSpace(e.Name) == "":
			return bad("rulesets[%d].name is empty", i)
		case strings.TrimSpace(e.Version) == "":
			return bad("rulesets[%d].version is empty", i)
		case strings.TrimSpace(e.URL) == "":
			return bad("rulesets[%d].url is empty", i)
		case e.SHA256 != "" && !digestPattern.MatchString(e.SHA256):
			return bad("rulesets[%d].sha256 is not a lowercase hex SHA-256", i)
		case e.RuleCount < 0:
			return bad("rulesets[%d].rule_count is negative", i)
		}
		seen[e.ID] = true
	}
	return nil
}

// FetchManifest downloads a manifest catalog so the UI can list the
// rule-sets a repository publishes. tokenEnv names the optional environment
// variable holding a bearer token for private repositories. Relative entry
// URLs are resolved against manifestURL.
func (m *Manager) FetchManifest(ctx context.Context, manifestURL, tokenEnv string) (Manifest, error) {
	token, err := bearerToken(tokenEnv)
	if err != nil {
		return Manifest{}, err
	}
	if err := validHTTPURL(manifestURL); err != nil {
		return Manifest{}, fmt.Errorf("%w: url: %v", ErrInvalidManifest, err)
	}
	base, _ := url.Parse(manifestURL)
	if base.Scheme == "http" && !m.opts.AllowPlainHTTP {
		return Manifest{}, ErrInsecureTransport
	}
	data, _, _, err := m.getAuth(ctx, manifestURL, "", MaxManifestBytes, token)
	if err != nil {
		return Manifest{}, err
	}
	man, err := DecodeManifest(data)
	if err != nil {
		return Manifest{}, err
	}
	for i := range man.RuleSets {
		e := &man.RuleSets[i]
		if e.URL, err = resolve(base, e.URL); err != nil {
			return Manifest{}, fmt.Errorf("%w: rulesets[%d].url: %v", ErrInvalidManifest, i, err)
		}
	}
	return man, nil
}

func resolve(base *url.URL, ref string) (string, error) {
	u, err := url.Parse(ref)
	if err != nil {
		return "", err
	}
	abs := base.ResolveReference(u).String()
	return abs, validHTTPURL(abs)
}

// Subscription returns a remote subscription for a manifest entry.
func (e ManifestEntry) Subscription(tokenEnv string) Subscription {
	return Subscription{
		ID:       e.ID,
		Type:     SourceRemote,
		URL:      e.URL,
		TokenEnv: tokenEnv,
		Enabled:  e.DefaultEnabled,
	}
}
