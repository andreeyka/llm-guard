package acmeip

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	"llm-guard/internal/config"
)

const testIP = "203.0.113.7"

func TestNewRejectsDirectoryHost(t *testing.T) {
	for _, directory := range []string{"https://../d", "https://./d", "https://..:443/d", "https://u@acme.test/d", "https://:443/d", "http://acme.test/d", `https://acme.test\evil/d`} {
		t.Run(directory, func(t *testing.T) {
			cfg := testConfig(t)
			cfg.Directory = directory
			if err := os.Mkdir(cfg.CacheDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if _, err := New(cfg); err == nil {
				t.Fatal("accepted unsafe directory")
			}
			if entries, err := os.ReadDir(cfg.CacheDir); err != nil || len(entries) != 0 {
				t.Fatalf("invalid URL touched cache: %v, %v", entries, err)
			}
		})
	}
	cfg := testConfig(t)
	cfg.Directory = "https://127.0.0.1:14000/dir"
	if _, err := New(cfg); err != nil {
		t.Fatal(err)
	}
}

func selfSigned(t *testing.T, ip string, notBefore, notAfter time.Time) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: notBefore, NotAfter: notAfter, IPAddresses: []net.IP{net.ParseIP(ip)}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func testConfig(t *testing.T) config.ACMEIPConfig {
	return config.ACMEIPConfig{IP: testIP, Directory: "https://ca.test/dir", CacheDir: t.TempDir() + "/tls",
		RenewBefore: 72 * time.Hour, RetryMin: time.Millisecond, RetryMax: 4 * time.Millisecond}
}

type fakeIssuer struct {
	t     *testing.T
	fails int32
	calls atomic.Int32
}

func (f *fakeIssuer) issue(context.Context) (*tls.Certificate, error) {
	if f.calls.Add(1) <= f.fails {
		return nil, errors.New("validation failed")
	}
	now := time.Now()
	return selfSigned(f.t, testIP, now, now.Add(160*time.Hour)), nil
}

func TestRenewalPoint(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	leaf := &x509.Certificate{NotBefore: start, NotAfter: start.Add(160 * time.Hour)}
	if got := renewalPoint(leaf, 72*time.Hour); !got.Equal(start.Add(88 * time.Hour)) {
		t.Fatal(got)
	}
	// renew_before longer than the lifetime falls back to half of it.
	if got := renewalPoint(leaf, 200*time.Hour); !got.Equal(start.Add(80 * time.Hour)) {
		t.Fatal(got)
	}
}

func TestBackoffGrowsAndCaps(t *testing.T) {
	m := &Manager{cfg: config.ACMEIPConfig{RetryMin: time.Minute, RetryMax: time.Hour}}
	for failures, want := range map[int]time.Duration{1: time.Minute, 2: 2 * time.Minute, 4: 8 * time.Minute, 30: time.Hour} {
		got := m.backoff(failures)
		if got < want || got > want+want/10 {
			t.Errorf("failures %d: %s, want about %s", failures, got, want)
		}
	}
}

func TestRunRetriesUntilIssuedAndPersists(t *testing.T) {
	cfg := testConfig(t)
	m, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	m.logf = t.Logf
	f := &fakeIssuer{t: t, fails: 3}
	m.issuer = f
	if _, err := m.getCertificate(&tls.ClientHelloInfo{}); err == nil {
		t.Fatal("served a certificate before issuance")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for !m.Status().Ready && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	s := m.Status()
	if !s.Ready || f.calls.Load() != 4 || s.Failures != 0 || s.LastError != "" || !s.RenewAt.Equal(s.NotAfter.Add(-72*time.Hour)) {
		t.Fatalf("status %+v after %d calls", s, f.calls.Load())
	}
	if c, err := m.getCertificate(&tls.ClientHelloInfo{}); err != nil || c.Leaf.NotAfter != s.NotAfter {
		t.Fatal(c, err)
	}
	// A restart reuses the stored certificate instead of issuing again.
	again, err := New(cfg)
	if err != nil || !again.Status().Ready || !again.Status().NotAfter.Equal(s.NotAfter) || !again.renewAt().After(time.Now()) {
		t.Fatal(again.Status(), err)
	}
}

func TestLoadRejectsForeignOrExpiredCertificate(t *testing.T) {
	cfg := testConfig(t)
	m, _ := New(cfg)
	now := time.Now()
	for name, c := range map[string]*tls.Certificate{
		"other ip": selfSigned(t, "198.51.100.1", now, now.Add(time.Hour)),
		"expired":  selfSigned(t, testIP, now.Add(-2*time.Hour), now.Add(-time.Hour)),
	} {
		if err := m.store(c); err != nil {
			t.Fatal(err)
		}
		if again, err := New(cfg); err != nil || again.Status().Ready {
			t.Errorf("%s: loaded %+v, %v", name, again.Status(), err)
		}
	}
}

func TestExpiredCertificateIsWithdrawnWhileRetrying(t *testing.T) {
	m, _ := New(testConfig(t))
	now := time.Now()
	m.install(selfSigned(t, testIP, now.Add(-2*time.Hour), now.Add(-time.Second)))
	m.fail(errors.New("down"), 1, now)
	if _, err := m.getCertificate(&tls.ClientHelloInfo{}); err == nil || m.Status().Ready {
		t.Fatal("expired certificate still served")
	}
}

func TestChallengeCertificateOnlyForAcmeALPN(t *testing.T) {
	m, _ := New(testConfig(t))
	now := time.Now()
	served := selfSigned(t, testIP, now, now.Add(time.Hour))
	challenge := selfSigned(t, testIP, now, now.Add(time.Hour))
	m.install(served)
	acmeHello := &tls.ClientHelloInfo{SupportedProtos: []string{acme.ALPNProto}}
	if _, err := m.getCertificate(acmeHello); err == nil {
		t.Fatal("answered a challenge that is not pending")
	}
	m.setChallenge(challenge)
	if c, _ := m.getCertificate(acmeHello); c != challenge {
		t.Fatal("challenge certificate not served")
	}
	if c, _ := m.getCertificate(&tls.ClientHelloInfo{SupportedProtos: []string{"http/1.1"}}); c != served {
		t.Fatal("regular client got the challenge certificate")
	}
}

// TestChallengeThroughServeTLS checks that http.Server.ServeTLS, which
// rewrites NextProtos, still lets a validator negotiate acme-tls/1 and see
// the challenge certificate, while browsers get the served one.
func TestChallengeThroughServeTLS(t *testing.T) {
	m, _ := New(testConfig(t))
	now := time.Now()
	served := selfSigned(t, testIP, now, now.Add(time.Hour))
	challenge := selfSigned(t, testIP, now, now.Add(2*time.Hour))
	m.install(served)
	m.setChallenge(challenge)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.NotFoundHandler(), TLSConfig: m.Config()}
	go srv.ServeTLS(ln, "", "")
	defer srv.Close()
	for _, tc := range []struct {
		protos []string
		want   *tls.Certificate
	}{{[]string{acme.ALPNProto}, challenge}, {[]string{"h2", "http/1.1"}, served}} {
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: tc.protos})
		if err != nil {
			t.Fatal(tc.protos, err)
		}
		st := c.ConnectionState()
		c.Close()
		if !st.PeerCertificates[0].NotAfter.Equal(tc.want.Leaf.NotAfter) {
			t.Errorf("%v: got certificate until %s", tc.protos, st.PeerCertificates[0].NotAfter)
		}
		if tc.protos[0] == acme.ALPNProto && st.NegotiatedProtocol != acme.ALPNProto {
			t.Errorf("negotiated %q", st.NegotiatedProtocol)
		}
	}
}
