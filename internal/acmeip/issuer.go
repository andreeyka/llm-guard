package acmeip

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"

	"golang.org/x/crypto/acme"
)

type acmeIssuer struct {
	m          *Manager
	client     *acme.Client
	registered bool
}

// issue runs one RFC 8555 order for the configured IP address, answering
// every pending authorization with tls-alpn-01 (RFC 8738).
func (a *acmeIssuer) issue(ctx context.Context) (*tls.Certificate, error) {
	cfg := a.m.cfg
	if !a.registered {
		acct := &acme.Account{}
		if cfg.Email != "" {
			acct.Contact = []string{"mailto:" + cfg.Email}
		}
		if _, err := a.client.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
			return nil, fmt.Errorf("register account: %w", err)
		}
		a.registered = true
	}
	var opts []acme.OrderOption
	if cfg.Profile != "" {
		opts = append(opts, acme.WithOrderIssuanceProfile(acme.ProfileName(cfg.Profile)))
	}
	order, err := a.client.AuthorizeOrder(ctx, acme.IPIDs(cfg.IP), opts...)
	if err != nil {
		return nil, fmt.Errorf("create order: %w", err)
	}
	for _, u := range order.AuthzURLs {
		if err := a.authorize(ctx, u); err != nil {
			return nil, err
		}
	}
	if order, err = a.client.WaitOrder(ctx, order.URI); err != nil {
		return nil, fmt.Errorf("wait order: %w", err)
	}
	// A fresh key per certificate: a leaked key dies with its certificate.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{IPAddresses: []net.IP{net.ParseIP(cfg.IP)}}, key)
	if err != nil {
		return nil, err
	}
	der, _, err := a.client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return nil, fmt.Errorf("finalize order: %w", err)
	}
	leaf, err := x509.ParseCertificate(der[0])
	if err != nil {
		return nil, err
	}
	if err := a.m.check(leaf); err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: der, PrivateKey: key, Leaf: leaf}, nil
}

func (a *acmeIssuer) authorize(ctx context.Context, url string) error {
	z, err := a.client.GetAuthorization(ctx, url)
	if err != nil {
		return fmt.Errorf("get authorization: %w", err)
	}
	if z.Status == acme.StatusValid {
		return nil
	}
	var chal *acme.Challenge
	for _, c := range z.Challenges {
		if c.Type == "tls-alpn-01" {
			chal = c
		}
	}
	if chal == nil {
		return errors.New("CA offered no tls-alpn-01 challenge")
	}
	cert, err := a.client.TLSALPN01ChallengeCert(chal.Token, a.m.cfg.IP)
	if err != nil {
		return err
	}
	a.m.setChallenge(&cert)
	defer a.m.setChallenge(nil)
	if _, err := a.client.Accept(ctx, chal); err != nil {
		return fmt.Errorf("accept challenge: %w", err)
	}
	if _, err := a.client.WaitAuthorization(ctx, z.URI); err != nil {
		return fmt.Errorf("tls-alpn-01 validation of %s on port 443: %w", a.m.cfg.IP, err)
	}
	return nil
}
