package endpoints

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
)

// CredentialPolicy names every place a client may present the credential its
// provider receives: request headers, query parameters, and URL userinfo,
// which the HTTP transport turns into the header Userinfo names when that
// header is absent. A layer that sets the policy replaces it as a whole.
type CredentialPolicy struct {
	Headers  []string `yaml:"headers"`
	Query    []string `yaml:"query"`
	Userinfo string   `yaml:"userinfo"`
}

func (p CredentialPolicy) validate() error {
	if len(p.Headers) == 0 {
		return fmt.Errorf("credentials.headers is empty")
	}
	for _, h := range p.Headers {
		if h == "" || !validToken(h) {
			return fmt.Errorf("invalid credentials header %q", h)
		}
	}
	for _, q := range p.Query {
		if q == "" {
			return fmt.Errorf("empty credentials query parameter")
		}
	}
	if !slices.ContainsFunc(p.Headers, func(h string) bool { return http.CanonicalHeaderKey(h) == http.CanonicalHeaderKey(p.Userinfo) }) {
		return fmt.Errorf("credentials.userinfo must name one of credentials.headers, not %q", p.Userinfo)
	}
	return nil
}

func validToken(s string) bool {
	for _, r := range s {
		if r <= ' ' || r >= 0x7f || r == ':' {
			return false
		}
	}
	return true
}

// CredentialState says what a request presents by the credential policy.
type CredentialState uint8

const (
	// CredentialNone: no source carries a value.
	CredentialNone CredentialState = iota
	// CredentialPresent: every source carries at most one value and the
	// identity is exactly what the provider receives.
	CredentialPresent
	// CredentialAmbiguous: a source repeats, or userinfo and the header the
	// transport would derive from it are both set; which one the provider
	// honors is not the host's to guess.
	CredentialAmbiguous
)

// Credential returns the credential identity of a request: every policy
// source as name and value, in policy order. Values are secrets: the host
// keeps only a digest of them.
func (c *Catalog) Credential(u *url.URL, h http.Header) ([]string, CredentialState) {
	p := c.credentials
	var parts []string
	ambiguous := false
	for _, name := range p.Headers {
		values := h.Values(name)
		if len(values) > 1 {
			ambiguous = true
		}
		for _, v := range values {
			parts = append(parts, "header:"+http.CanonicalHeaderKey(name), v)
		}
	}
	query := u.Query()
	for _, name := range p.Query {
		values := query[name]
		if len(values) > 1 {
			ambiguous = true
		}
		for _, v := range values {
			parts = append(parts, "query:"+name, v)
		}
	}
	if u.User != nil {
		if h.Get(p.Userinfo) != "" {
			ambiguous = true
		}
		parts = append(parts, "userinfo", u.User.String())
	}
	switch {
	case ambiguous:
		return nil, CredentialAmbiguous
	case len(parts) == 0:
		return nil, CredentialNone
	}
	return parts, CredentialPresent
}
