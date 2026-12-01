package main

import (
	"crypto/tls"
	"fmt"
	"net/netip"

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

// loadPublic loads certificates for public mode after the process registry
// has validated the keys. It returns nil in local mode.
func loadPublic(cfg config.Config, proxyKey, adminKey access.Key) (*public, error) {
	if !cfg.Public() {
		return nil, nil
	}
	p := &public{proxyKey: proxyKey, adminKey: adminKey}
	var err error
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
