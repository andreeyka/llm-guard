package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/netip"
	"os"

	"llm-guard/internal/access"
	"llm-guard/internal/acmeip"
	"llm-guard/internal/config"
)

// certificates serves the shared certificate to both listeners. It is either
// a pair of files reloaded on SIGHUP or a self-renewing ACME IP certificate.
type certificates interface {
	Config() *tls.Config
	Reload() error
}

// public holds what public mode adds to a run: the keys, the shared
// certificate and the egress exceptions.
type public struct {
	certs    certificates
	acme     *acmeip.Manager // set with tls.acme_ip; renews in the background
	proxyKey access.Key
	adminKey access.Key
	allow    []netip.Prefix
}

// loadPublic reads the keys and certificate for a configuration with tls.
// It returns nil in local mode. Keys must be distinct from each other and
// from the project key, so a leaked proxy key never opens the journal.
func loadPublic(cfg config.Config, project []byte) (*public, error) {
	if !cfg.Public() {
		return nil, nil
	}
	projectKey := access.KeyFromBytes(projectBytes(project))
	proxyKey, err := access.ParseKey("LLM_GUARD_PROXY_KEY", os.Getenv("LLM_GUARD_PROXY_KEY"))
	if err != nil {
		return nil, err
	}
	if proxyKey.Equal(projectKey) {
		return nil, errors.New("LLM_GUARD_PROXY_KEY must differ from LLM_GUARD_PROJECT_KEY")
	}
	p := &public{proxyKey: proxyKey}
	if cfg.Journal.Enabled {
		if p.adminKey, err = access.ParseKey("LLM_GUARD_ADMIN_KEY", os.Getenv("LLM_GUARD_ADMIN_KEY")); err != nil {
			return nil, err
		}
		if p.adminKey.Equal(proxyKey) || p.adminKey.Equal(projectKey) {
			return nil, errors.New("LLM_GUARD_ADMIN_KEY must differ from the proxy and project keys")
		}
	}
	for _, cidr := range cfg.Egress.AllowCIDRs {
		p.allow = append(p.allow, netip.MustParsePrefix(cidr))
	}
	if a := cfg.TLS.ACMEIP; a != nil {
		if p.acme, err = acmeip.New(*a); err != nil {
			return nil, fmt.Errorf("tls.acme_ip: %w", err)
		}
		p.certs = p.acme
	} else if p.certs, err = access.LoadCertificates(cfg.TLS.CertFile, cfg.TLS.KeyFile); err != nil {
		return nil, err
	}
	return p, nil
}

// projectBytes is the project key, or 32 zero bytes when the mode needs none,
// for comparisons with the other keys.
func projectBytes(project []byte) []byte {
	if project == nil {
		return make([]byte, 32)
	}
	return project
}
