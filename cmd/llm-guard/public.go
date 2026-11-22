package main

import (
	"errors"
	"net/netip"
	"os"

	"llm-guard/internal/access"
	"llm-guard/internal/config"
	"llm-guard/internal/domain"
)

// public holds what public mode adds to a run: the keys, the shared
// certificate and the egress exceptions.
type public struct {
	certs    *access.Certificates
	proxyKey access.Key
	adminKey access.Key
	allow    []netip.Prefix
}

// loadPublic reads the keys and certificate for a configuration with tls.
// It returns nil in local mode. Keys must be distinct from each other and
// from the project key, so a leaked proxy key never opens the journal.
func loadPublic(cfg config.Config, project domain.SessionKey) (*public, error) {
	if !cfg.Public() {
		return nil, nil
	}
	raw := project.Reveal()
	projectKey := access.KeyFromBytes(raw[:])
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
	if p.certs, err = access.LoadCertificates(cfg.TLS.CertFile, cfg.TLS.KeyFile); err != nil {
		return nil, err
	}
	return p, nil
}
