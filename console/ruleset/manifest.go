package ruleset

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Manifest is the `manifest.json` catalog of a rule-set repository.
type Manifest struct {
	Format    int             `json:"format"`
	UpdatedAt string          `json:"updated_at"`
	PublicKey string          `json:"public_key,omitempty"`
	RuleSets  []ManifestEntry `json:"rulesets"`
}

// ManifestEntry describes one published rule-set. URL and SigURL are
// absolute after FetchManifest resolves them against the manifest URL.
type ManifestEntry struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Version        string `json:"version"`
	Description    string `json:"description,omitempty"`
	URL            string `json:"url"`
	SigURL         string `json:"sig_url,omitempty"`
	SHA256         string `json:"sha256"`
	RuleCount      int    `json:"rule_count"`
	DefaultEnabled bool   `json:"default_enabled"`
}

// ErrInvalidManifest marks every manifest decoding or validation failure.
var ErrInvalidManifest = errors.New("invalid rule-set manifest")

// DecodeManifest strictly reads and validates a manifest.
func DecodeManifest(data []byte) (Manifest, error) {
	if len(data) > MaxManifestBytes {
		return Manifest{}, fmt.Errorf("%w: exceeds %d bytes", ErrInvalidManifest, MaxManifestBytes)
	}
	var m Manifest
	if err := strictJSON(data, &m); err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	return m, m.Validate()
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
	if m.PublicKey != "" {
		if _, err := ParsePublicKey(m.PublicKey); err != nil {
			return bad("%v", err)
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
		case !digestPattern.MatchString(e.SHA256):
			return bad("rulesets[%d].sha256 is not a lowercase hex SHA-256", i)
		case e.RuleCount < 0:
			return bad("rulesets[%d].rule_count is negative", i)
		}
		seen[e.ID] = true
	}
	return nil
}

// FetchManifest downloads a manifest catalog so the UI can list the
// rule-sets a repository publishes. With a non-empty pubKey the manifest
// must carry a valid signature at manifestURL + ".sig"; with an empty pubKey
// it is read unsigned (discovery only: every artifact is still verified
// against its subscription's key when it is loaded). Relative entry URLs are
// resolved against manifestURL.
func (m *Manager) FetchManifest(ctx context.Context, manifestURL, pubKey string) (Manifest, error) {
	return m.FetchManifestWithToken(ctx, manifestURL, pubKey, "")
}

// FetchManifestWithToken is FetchManifest for a private source: tokenEnv
// names the environment variable of the bearer token (see
// Subscription.TokenEnv). Entries of the returned manifest inherit it.
func (m *Manager) FetchManifestWithToken(ctx context.Context, manifestURL, pubKey, tokenEnv string) (Manifest, error) {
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
	if pubKey != "" {
		sig, _, _, err := m.getAuth(ctx, manifestURL+".sig", "", MaxSignatureBytes, token)
		if err != nil {
			return Manifest{}, fmt.Errorf("%w: %v", ErrSignature, err)
		}
		if err := Verify(pubKey, data, sig); err != nil {
			return Manifest{}, err
		}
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
		if e.SigURL != "" {
			if e.SigURL, err = resolve(base, e.SigURL); err != nil {
				return Manifest{}, fmt.Errorf("%w: rulesets[%d].sig_url: %v", ErrInvalidManifest, i, err)
			}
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

// Subscription returns a remote subscription for a manifest entry. publicKey
// defaults to the manifest key when empty.
func (e ManifestEntry) Subscription(publicKey string) Subscription {
	return Subscription{
		ID:        e.ID,
		Type:      SourceRemote,
		URL:       e.URL,
		SigURL:    e.SigURL,
		PublicKey: publicKey,
		Enabled:   e.DefaultEnabled,
	}
}

// Release is a published artifact: its canonical bytes, `.sig` file content
// and manifest entry.
type Release struct {
	Data      []byte
	Signature []byte
	Entry     ManifestEntry
}

// Publish encodes and signs an artifact for a repository. url is where the
// artifact will be served; the signature is expected at url + ".sig".
func Publish(a Artifact, privateSeed, url string) (Release, error) {
	data, err := Encode(a)
	if err != nil {
		return Release{}, err
	}
	sig, err := Sign(privateSeed, data)
	if err != nil {
		return Release{}, err
	}
	return Release{
		Data:      data,
		Signature: EncodeSignature(sig),
		Entry: ManifestEntry{
			ID: a.ID, Name: a.Name, Version: a.Version, Description: a.Description,
			URL: url, SHA256: Digest(data), RuleCount: len(a.Rules),
		},
	}, nil
}
