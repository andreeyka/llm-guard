package config

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/andreeyka/llm-guard/console/egress"
)

// LetsEncryptDirectory is the production ACME directory. Its staging twin,
// https://acme-staging-v02.api.letsencrypt.org/directory, issues untrusted
// certificates under much higher rate limits and suits first trials.
const LetsEncryptDirectory = "https://acme-v02.api.letsencrypt.org/directory"

// ACMEIPConfig replaces cert_file and key_file for servers without a domain
// or a provisioned certificate: guard obtains a Let's Encrypt certificate for
// its public IP address itself, watches its lifetime and reissues it before
// it expires. Validation uses tls-alpn-01, answered on whichever listener
// uses port 443, so one of them must listen there.
type ACMEIPConfig struct {
	// IP is the public address written into the certificate. Behind NAT it
	// differs from the local address the listeners bind to.
	IP        string `yaml:"ip"`
	Directory string `yaml:"directory"`
	// Profile selects the ACME issuance profile. Let's Encrypt issues IP
	// certificates only under "shortlived" (about 160 hours).
	Profile  string `yaml:"profile"`
	Email    string `yaml:"email"`
	CacheDir string `yaml:"cache_dir"`
	// RenewBefore starts renewal this long before expiry. When it is not
	// shorter than the certificate lifetime, renewal starts at half of it.
	RenewBefore time.Duration `yaml:"renew_before"`
	// RetryMin and RetryMax bound the exponential backoff between failed
	// attempts. Retries continue past expiry until a certificate is issued.
	RetryMin time.Duration `yaml:"retry_min"`
	RetryMax time.Duration `yaml:"retry_max"`
}

func (a *ACMEIPConfig) setDefaults() {
	if a.Directory == "" {
		a.Directory = LetsEncryptDirectory
	}
	if a.Profile == "" {
		a.Profile = "shortlived"
	}
	if a.CacheDir == "" {
		a.CacheDir = ".llm-guard-tls"
	}
	if a.RenewBefore == 0 {
		a.RenewBefore = 72 * time.Hour
	}
	if a.RetryMin == 0 {
		a.RetryMin = 5 * time.Minute
	}
	if a.RetryMax == 0 {
		a.RetryMax = time.Hour
	}
}

func (c *Config) validateACMEIP() error {
	a := c.TLS.ACMEIP
	if c.TLS.CertFile != "" || c.TLS.KeyFile != "" {
		return errors.New("tls takes either cert_file and key_file or acme_ip")
	}
	a.setDefaults()
	ip, err := netip.ParseAddr(a.IP)
	if err != nil || !egress.Public(ip) {
		return errors.New("tls.acme_ip.ip must be a public IP address")
	}
	if _, err := ACMEDirectoryHost(a.Directory); err != nil {
		return err
	}
	if a.RenewBefore <= 0 || a.RetryMin <= 0 || a.RetryMax < a.RetryMin {
		return errors.New("tls.acme_ip requires positive renew_before and 0 < retry_min <= retry_max")
	}
	if port(c.Listen) != "443" && (!c.Journal.Enabled || port(c.Admin.Listen) != "443") {
		return errors.New("tls.acme_ip answers the tls-alpn-01 challenge on port 443: set listen or admin.listen (with the journal enabled) to port 443")
	}
	return nil
}

// ACMEDirectoryHost validates an HTTPS ACME directory URL and returns its host,
// including any port, suitable for use as one cache directory component.
func ACMEDirectoryHost(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil ||
		u.Hostname() == "" || u.Hostname() == "." || u.Hostname() == ".." || strings.ContainsAny(u.Host, `/\`) {
		return "", errors.New("tls.acme_ip.directory must be a valid https URL")
	}
	return u.Host, nil
}

func port(addr string) string {
	_, p, _ := net.SplitHostPort(addr)
	return p
}
