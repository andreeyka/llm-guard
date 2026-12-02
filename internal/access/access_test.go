package access

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	syntheticKey   = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	syntheticOther = "ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
)

func TestDialControlRejectsZonedAddress(t *testing.T) {
	if err := DialControl([]int{443}, nil)("tcp", "[2606:4700:4700::1111%eth0]:443", nil); err != ErrDestination {
		t.Fatalf("got %v, want ErrDestination", err)
	}
}

func TestKeyParsingAndComparison(t *testing.T) {
	for _, bad := range []string{"", "zz", strings.Repeat("ab", MinKeyBytes-1), "not hex at all, but long enough to pass a length check...."} {
		if _, err := ParseKey("LLM_GUARD_PROXY_KEY", bad); err == nil || !strings.Contains(err.Error(), "LLM_GUARD_PROXY_KEY") {
			t.Fatalf("accepted %q: %v", bad, err)
		}
	}
	k, err := ParseKey("K", syntheticKey)
	if err != nil {
		t.Fatal(err)
	}
	if !k.Match(syntheticKey) || !k.Match(strings.ToUpper(syntheticKey)) || k.Match(syntheticOther) || k.Match("") || k.Match("xyz") || k.Match(syntheticKey[:62]) {
		t.Fatal("match")
	}
	other, _ := ParseKey("K", syntheticOther)
	same, _ := ParseKey("K", strings.ToUpper(syntheticKey))
	if !k.Equal(same) || k.Equal(other) || (Key{}).Match(syntheticKey) || (Key{}).Equal(Key{}) {
		t.Fatal("equal")
	}
	if string(k.Derive("a")) == string(k.Derive("b")) || string(k.Derive("a")) == string(other.Derive("a")) {
		t.Fatal("derive")
	}
	encoded, _ := json.Marshal(struct{ K Key }{k})
	for _, s := range []string{fmt.Sprint(k), fmt.Sprintf("%v %+v %#v %s %x", k, k, k, k, k), string(encoded)} {
		if strings.Contains(s, "0102") || !strings.Contains(s, redacted) {
			t.Fatalf("key leaked: %s", s)
		}
	}
}

func basic(user, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
}

func TestProxyFilter(t *testing.T) {
	k, _ := ParseKey("K", syntheticKey)
	filter := ProxyFilter(k, []int{443})
	cases := []struct {
		name, method, target, auth string
		status                     int
	}{
		{"no credentials", http.MethodConnect, "api.example:443", "", 407},
		{"wrong key", http.MethodConnect, "api.example:443", basic("guard", syntheticOther), 407},
		{"bearer is not basic", http.MethodConnect, "api.example:443", "Bearer " + syntheticKey, 407},
		{"user name only", http.MethodConnect, "api.example:443", "Basic " + base64.StdEncoding.EncodeToString([]byte(syntheticKey)), 407},
		{"plain HTTP", http.MethodGet, "http://127.0.0.1:9081/api/v1/status", basic("guard", syntheticKey), 405},
		{"port not allowed", http.MethodConnect, "api.example:22", basic("guard", syntheticKey), 403},
		{"no port", http.MethodConnect, "api.example", basic("guard", syntheticKey), 403},
		{"tunnel", http.MethodConnect, "api.example:443", basic("any-user", syntheticKey), 0},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, c.target, nil)
		if c.method == http.MethodConnect {
			r.Host = c.target
		}
		if c.auth != "" {
			r.Header.Set("Proxy-Authorization", c.auth)
		}
		w := httptest.NewRecorder()
		ok := filter(w, r)
		if ok != (c.status == 0) || (!ok && w.Code != c.status) {
			t.Fatalf("%s: ok=%v code=%d", c.name, ok, w.Code)
		}
		if c.status == 407 && w.Header().Get("Proxy-Authenticate") == "" {
			t.Fatalf("%s: missing challenge", c.name)
		}
		if ok && r.Header.Get("Proxy-Authorization") != "" {
			t.Fatalf("%s: credential kept on the request", c.name)
		}
	}
}

func TestDialControl(t *testing.T) {
	control := DialControl([]int{443}, nil)
	for _, addr := range []string{
		"127.0.0.1:443", "[::1]:443", "169.254.169.254:443", "10.0.0.1:443", "172.16.0.1:443", "192.168.1.1:443",
		"100.64.0.1:443", "0.0.0.0:443", "[::]:443", "[::ffff:127.0.0.1]:443", "[::ffff:169.254.169.254]:443",
		"[64:ff9b::a9fe:a9fe]:443", "[fe80::1]:443", "[fc00::1]:443", "224.0.0.1:443", "255.255.255.255:443",
		"8.8.8.8:80", "8.8.8.8:8443", "not-an-ip:443",
	} {
		if err := control("tcp", addr, nil); err == nil {
			t.Errorf("allowed %s", addr)
		}
	}
	for _, addr := range []string{"8.8.8.8:443", "[2606:4700:4700::1111]:443", "[::ffff:8.8.8.8]:443"} {
		if err := control("tcp", addr, nil); err != nil {
			t.Errorf("rejected %s: %v", addr, err)
		}
	}
	allow := DialControl([]int{443, 8443}, []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")})
	if allow("tcp", "10.20.1.2:8443", nil) != nil || allow("tcp", "10.21.1.2:8443", nil) == nil || allow("tcp", "10.20.1.2:22", nil) == nil {
		t.Fatal("allow_cidrs")
	}
}

// Name resolution happens before Control, so a name that resolves to loopback is refused.
func TestDialControlAppliesToResolvedNames(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	var n int
	fmt.Sscan(port, &n)
	d := net.Dialer{Control: DialControl([]int{n}, nil), Timeout: time.Second}
	if c, err := d.Dial("tcp", net.JoinHostPort("localhost", port)); err == nil {
		c.Close()
		t.Fatal("dialed localhost")
	}
}

func writeCert(t *testing.T, dir, name string) (string, string, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{name}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600)
	cert, _ := x509.ParseCertificate(der)
	return certFile, keyFile, cert
}

func TestCertificatesReload(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, first := writeCert(t, dir, "first.test")
	certs, err := LoadCertificates(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	served := func() *x509.Certificate {
		c, err := certs.Config().GetCertificate(&tls.ClientHelloInfo{})
		if err != nil {
			t.Fatal(err)
		}
		leaf, _ := x509.ParseCertificate(c.Certificate[0])
		return leaf
	}
	if !served().Equal(first) {
		t.Fatal("first")
	}
	_, _, second := writeCert(t, dir, "second.test")
	if err := certs.Reload(); err != nil || !served().Equal(second) {
		t.Fatal("reload", err)
	}
	os.WriteFile(keyFile, []byte("broken"), 0600)
	if err := certs.Reload(); err == nil || !served().Equal(second) {
		t.Fatal("a failed reload must keep the previous certificate", err)
	}
	if certs.Config().MinVersion != tls.VersionTLS12 {
		t.Fatal("min version")
	}
	if _, err := LoadCertificates(filepath.Join(dir, "missing"), keyFile); err == nil {
		t.Fatal("missing file")
	}
}

func TestProxyFilterClosesRefused(t *testing.T) {
	key, _ := ParseKey("K", syntheticKey)
	for _, tc := range []struct {
		method, target, auth string
		status               int
	}{
		{"CONNECT", "api.test:443", "", 407},
		{"GET", "http://api.test/", basic("u", syntheticKey), 405},
		{"CONNECT", "api.test:22", basic("u", syntheticKey), 403},
	} {
		r := httptest.NewRequest(tc.method, tc.target, nil)
		if tc.method == "CONNECT" {
			r.Host = tc.target
		}
		r.Header.Set("Proxy-Authorization", tc.auth)
		w := httptest.NewRecorder()
		ProxyFilter(key, []int{443})(w, r)
		if w.Code != tc.status || w.Header().Get("Connection") != "close" {
			t.Errorf("status=%d Connection=%q", w.Code, w.Header().Get("Connection"))
		}
	}
}

func TestProxyFilterClosesStalledBody(t *testing.T) {
	key, _ := ParseKey("K", syntheticKey)
	p, err := proxy.NewProxy(&proxy.Options{CaRootPath: t.TempDir(), IdleTimeout: 100 * time.Millisecond, ReadHeaderTimeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	p.SetEntryFilter(ProxyFilter(key, []int{443}))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- p.Serve(ln) }()
	defer func() { p.Close(); <-done }()
	for _, method := range []string{"POST", "CONNECT"} {
		for _, size := range []int{0, 1000, 300000} {
			t.Run(fmt.Sprintf("%s/%d", method, size), func(t *testing.T) {
				c, err := net.Dial("tcp", ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(time.Second))
				target := "http://api.test/"
				if method == "CONNECT" {
					target = "api.test:443"
				}
				fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: api.test:443\r\nContent-Length: %d\r\n\r\n", method, target, size)
				br := bufio.NewReader(c)
				res, err := http.ReadResponse(br, nil)
				if err != nil {
					t.Fatal(err)
				}
				if res.StatusCode != 407 || !res.Close {
					t.Fatalf("status=%d close=%v", res.StatusCode, res.Close)
				}
				if _, err := io.Copy(io.Discard, res.Body); err != nil {
					t.Fatal(err)
				}
				res.Body.Close()
				if _, err := br.ReadByte(); err != io.EOF {
					t.Fatalf("connection not closed after refusal: %v", err)
				}
			})
		}
	}
}
