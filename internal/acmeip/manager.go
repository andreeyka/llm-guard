// Package acmeip obtains and keeps alive a Let's Encrypt certificate for a
// bare public IP address, for servers that have neither a domain nor a
// provisioned certificate.
//
// Lifecycle: on start the cached certificate is loaded. Without a usable one
// it is issued at once. Afterwards the manager sleeps until the renewal point
// (NotAfter - renew_before, or half of the lifetime for short certificates),
// reissues, and repeats. A failed attempt is retried with exponential backoff
// between retry_min and retry_max, also after the certificate has expired.
// Listeners keep serving the old certificate until the new one is stored.
//
// Let's Encrypt validates IP identifiers only over http-01 (port 80) or
// tls-alpn-01 (port 443). This package answers tls-alpn-01 through the
// GetCertificate hook of every listener it is attached to.
package acmeip

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"golang.org/x/crypto/acme"

	"llm-guard/internal/config"
)

// recheck caps a single sleep so suspend or clock steps are noticed.
const recheck = time.Hour

// attemptTimeout bounds one full issuance: order, validation, finalization.
const attemptTimeout = 5 * time.Minute

// Status is a snapshot of the certificate lifecycle for operators.
type Status struct {
	Mode        string    `json:"mode"`
	IP          string    `json:"ip"`
	Ready       bool      `json:"ready"`
	NotBefore   time.Time `json:"not_before,omitzero"`
	NotAfter    time.Time `json:"not_after,omitzero"`
	RenewAt     time.Time `json:"renew_at,omitzero"`
	LastAttempt time.Time `json:"last_attempt,omitzero"`
	NextAttempt time.Time `json:"next_attempt,omitzero"`
	Failures    int       `json:"failures"`
	LastError   string    `json:"last_error,omitempty"`
}

// issuer performs one complete issuance. The ACME client implements it;
// tests substitute a fake.
type issuer interface {
	issue(ctx context.Context) (*tls.Certificate, error)
}

type Manager struct {
	cfg    config.ACMEIPConfig
	dir    string
	now    func() time.Time
	issuer issuer
	logf   func(string, ...any)

	mu        sync.RWMutex
	cert      *tls.Certificate
	challenge *tls.Certificate
	status    Status
}

// New prepares the cache directory and loads a cached certificate, if any.
func New(cfg config.ACMEIPConfig) (*Manager, error) {
	u, err := url.Parse(cfg.Directory)
	if err != nil {
		return nil, err
	}
	// Certificates and the account key are per CA, so staging and
	// production never shadow each other.
	dir := filepath.Join(cfg.CacheDir, u.Host)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	for _, d := range []string{cfg.CacheDir, dir} {
		info, err := os.Stat(d)
		if err != nil {
			return nil, err
		}
		if info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("%s requires owner-only permissions", d)
		}
	}
	m := &Manager{cfg: cfg, dir: dir, now: time.Now, logf: log.Printf,
		status: Status{Mode: "acme_ip", IP: cfg.IP}}
	key, err := loadOrCreateKey(filepath.Join(dir, "account.key"))
	if err != nil {
		return nil, fmt.Errorf("acme account key: %w", err)
	}
	m.issuer = &acmeIssuer{m: m, client: &acme.Client{Key: key, DirectoryURL: cfg.Directory, UserAgent: "llm-guard"}}
	if c, err := m.load(); err == nil {
		m.install(c)
		m.logf("tls: loaded certificate for %s valid until %s", cfg.IP, c.Leaf.NotAfter.Format(time.RFC3339))
	} else if !errors.Is(err, os.ErrNotExist) {
		m.logf("tls: ignoring cached certificate: %v", err)
	}
	return m, nil
}

// Config returns a server configuration backed by the managed certificate.
// Each listener should get its own copy.
func (m *Manager) Config() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1", acme.ALPNProto}, GetCertificate: m.getCertificate}
}

func (m *Manager) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if slices.Contains(hello.SupportedProtos, acme.ALPNProto) {
		if m.challenge == nil {
			return nil, errors.New("acme: no pending tls-alpn-01 challenge")
		}
		return m.challenge, nil
	}
	if m.cert == nil {
		return nil, errors.New("acme: certificate is not issued yet")
	}
	return m.cert, nil
}

// Reload is a no-op: the manager renews on its own schedule. It lets the
// manager stand in for certificates reloaded from disk on SIGHUP.
func (m *Manager) Reload() error { return nil }

func (m *Manager) Status() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.status
}

// Run keeps the certificate valid until ctx is cancelled.
func (m *Manager) Run(ctx context.Context) {
	failures := 0
	for {
		now := m.now()
		next := m.renewAt()
		if !now.Before(next) {
			m.setAttempt(now)
			err := m.renew(ctx)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				failures++
				wait := m.backoff(failures)
				m.fail(err, failures, m.now().Add(wait))
				m.logf("tls: certificate attempt %d failed, retry in %s: %v", failures, wait, err)
				if !sleep(ctx, wait) {
					return
				}
				continue
			}
			failures = 0
			continue
		}
		m.mu.Lock()
		m.status.NextAttempt = next
		m.mu.Unlock()
		if !sleep(ctx, min(next.Sub(now), recheck)) {
			return
		}
	}
}

// renewAt is the moment the next issuance should start; zero means now.
func (m *Manager) renewAt() time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.cert == nil {
		return time.Time{}
	}
	return renewalPoint(m.cert.Leaf, m.cfg.RenewBefore)
}

func renewalPoint(leaf *x509.Certificate, before time.Duration) time.Time {
	lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
	if before >= lifetime {
		return leaf.NotBefore.Add(lifetime / 2)
	}
	return leaf.NotAfter.Add(-before)
}

func (m *Manager) backoff(failures int) time.Duration {
	d := m.cfg.RetryMin
	for i := 1; i < failures && d < m.cfg.RetryMax; i++ {
		d *= 2
	}
	d = min(d, m.cfg.RetryMax)
	// Up to 10% jitter keeps restarts from hitting the CA in lockstep.
	if j, err := rand.Int(rand.Reader, big.NewInt(int64(d/10)+1)); err == nil {
		d += time.Duration(j.Int64())
	}
	return d
}

func (m *Manager) renew(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	c, err := m.issuer.issue(ctx)
	if err != nil {
		return err
	}
	if err := m.store(c); err != nil {
		return fmt.Errorf("store certificate: %w", err)
	}
	m.install(c)
	m.logf("tls: issued certificate for %s valid until %s, renewal at %s", m.cfg.IP,
		c.Leaf.NotAfter.Format(time.RFC3339), renewalPoint(c.Leaf, m.cfg.RenewBefore).Format(time.RFC3339))
	return nil
}

func (m *Manager) install(c *tls.Certificate) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cert = c
	m.status.Ready = true
	m.status.NotBefore, m.status.NotAfter = c.Leaf.NotBefore, c.Leaf.NotAfter
	m.status.RenewAt = renewalPoint(c.Leaf, m.cfg.RenewBefore)
	m.status.Failures, m.status.LastError = 0, ""
}

func (m *Manager) setAttempt(t time.Time) {
	m.mu.Lock()
	m.status.LastAttempt = t
	m.mu.Unlock()
}

func (m *Manager) fail(err error, failures int, next time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.status.Failures, m.status.LastError, m.status.NextAttempt = failures, err.Error(), next
	// An expired certificate is useless; stop presenting it.
	if m.cert != nil && !m.now().Before(m.cert.Leaf.NotAfter) {
		m.cert, m.status.Ready = nil, false
	}
}

func (m *Manager) setChallenge(c *tls.Certificate) {
	m.mu.Lock()
	m.challenge = c
	m.mu.Unlock()
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// load reads the cached certificate and rejects one that no longer fits.
func (m *Manager) load() (*tls.Certificate, error) {
	c, err := tls.LoadX509KeyPair(filepath.Join(m.dir, "cert.pem"), filepath.Join(m.dir, "key.pem"))
	if err != nil {
		return nil, err
	}
	if err := m.check(c.Leaf); err != nil {
		return nil, err
	}
	return &c, nil
}

func (m *Manager) check(leaf *x509.Certificate) error {
	ip := net.ParseIP(m.cfg.IP)
	if !slices.ContainsFunc(leaf.IPAddresses, ip.Equal) {
		return fmt.Errorf("certificate does not cover %s", m.cfg.IP)
	}
	if !m.now().Before(leaf.NotAfter) {
		return errors.New("certificate has expired")
	}
	return nil
}

func (m *Manager) store(c *tls.Certificate) error {
	var chain []byte
	for _, der := range c.Certificate {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	der, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		return err
	}
	// The key goes first: a crash between the renames leaves a new key with
	// an old certificate, which load rejects as a mismatched pair.
	if err := writeFile(filepath.Join(m.dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err != nil {
		return err
	}
	return writeFile(filepath.Join(m.dir, "cert.pem"), chain)
}

func writeFile(name string, data []byte) error {
	tmp := name + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, name)
}

func loadOrCreateKey(name string) (crypto.Signer, error) {
	if data, err := os.ReadFile(name); err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, errors.New("invalid PEM")
		}
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		s, ok := k.(crypto.Signer)
		if !ok {
			return nil, errors.New("unsupported key type")
		}
		return s, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return k, writeFile(name, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}
