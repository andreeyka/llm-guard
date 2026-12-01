package cert

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

func memoryCA(t *testing.T) *SelfSignCA {
	t.Helper()
	c, err := NewSelfSignCAMemory()
	if err != nil {
		t.Fatal(err)
	}
	return c.(*SelfSignCA)
}

func TestSelfSignCAFileModes(t *testing.T) {
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)
	dir := filepath.Join(t.TempDir(), "ca")
	if _, err := NewSelfSignCA(dir); err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]os.FileMode{"": 0700, "mitmproxy-ca.pem": 0600, "mitmproxy-ca-cert.pem": 0644, "mitmproxy-ca-cert.cer": 0644} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != mode {
			t.Errorf("%s mode = %o, want %o", name, info.Mode().Perm(), mode)
		}
	}
}

func TestDummyCertSerials(t *testing.T) {
	ca := memoryCA(t)
	if ca.RootCert.SerialNumber.Sign() <= 0 || ca.RootCert.SerialNumber.BitLen() <= 64 {
		t.Error("root serial is not a positive random 128-bit number")
	}
	var wg sync.WaitGroup
	serials := make(chan string, 200)
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := ca.DummyCert("example.test")
			if err != nil {
				t.Error(err)
				return
			}
			leaf, err := x509.ParseCertificate(c.Certificate[0])
			if err != nil {
				t.Error(err)
				return
			}
			if leaf.SerialNumber.Sign() <= 0 || leaf.SerialNumber.BitLen() <= 64 {
				t.Error("leaf serial is not a positive random 128-bit number")
			}
			serials <- leaf.SerialNumber.String()
		}()
	}
	wg.Wait()
	close(serials)
	seen := map[string]bool{}
	for s := range serials {
		if seen[s] {
			t.Errorf("duplicate serial %s", s)
		}
		seen[s] = true
	}
}

func TestGetCertRenewsExpiringLeaf(t *testing.T) {
	ca := memoryCA(t)
	old, err := ca.GetCert("example.test")
	if err != nil {
		t.Fatal(err)
	}
	old.Leaf = &x509.Certificate{NotAfter: time.Now().Add(time.Hour)}
	fresh, err := ca.GetCert("example.test")
	if err != nil {
		t.Fatal(err)
	}
	if fresh == old {
		t.Fatal("returned expiring cached certificate")
	}
	if fresh.Leaf == nil {
		t.Fatal("missing parsed leaf")
	}
	cached, err := ca.GetCert("example.test")
	if err != nil {
		t.Fatal(err)
	}
	if cached != fresh {
		t.Fatal("healthy leaf was not cached")
	}
}

func TestLeafNotAfterWithinRoot(t *testing.T) {
	ca := memoryCA(t)
	ca.RootCert.NotAfter = time.Now().Add(48 * time.Hour).Truncate(time.Second)
	c, err := ca.DummyCert("example.test")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaf.NotAfter.After(ca.RootCert.NotAfter) {
		t.Fatal("leaf outlives root")
	}
	if c.Leaf == nil {
		t.Fatal("missing parsed leaf")
	}
}

func TestGetCertCachesLeafUntilRootExpiry(t *testing.T) {
	ca := memoryCA(t)
	// X.509 dates have second precision even for an in-memory CA.
	ca.RootCert.NotAfter = time.Now().Add(time.Hour)
	first, err := ca.GetCert("example.test")
	if err != nil {
		t.Fatal(err)
	}
	if !first.Leaf.NotAfter.Equal(ca.RootCert.NotAfter.Truncate(time.Second)) {
		t.Fatal("leaf is not bounded by root expiry")
	}
	next, err := ca.GetCert("example.test")
	if err != nil {
		t.Fatal(err)
	}
	if next != first {
		t.Fatal("reissued a leaf that already reaches root expiry")
	}
	first.Leaf.NotAfter = time.Now().Add(-time.Second)
	ca.RootCert.NotAfter = first.Leaf.NotAfter
	next, err = ca.GetCert("example.test")
	if err != nil {
		t.Fatal(err)
	}
	if next == first {
		t.Fatal("reused expired cached leaf")
	}
}
