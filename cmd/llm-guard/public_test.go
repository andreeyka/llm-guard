package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	testProxyKey = "1111111111111111111111111111111111111111111111111111111111111111"
	testAdminKey = "2222222222222222222222222222222222222222222222222222222222222222"
)

// TestMain lets a test re-run this binary as the CLI, so the child can trust a
// synthetic upstream through SSL_CERT_FILE as a real deployment trusts public CAs.
func TestMain(m *testing.M) {
	if file := os.Getenv("LLM_GUARD_TEST_RUN_CONFIG"); file != "" {
		if err := run(file); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("loopback unavailable: %v", err)
	}
	defer l.Close()
	return l.Addr().String()
}

// listenerCert writes a self-signed certificate for 127.0.0.1, standing in for
// the public certificate of the guard's own listeners.
func listenerCert(t *testing.T, dir string) (certFile, keyFile string, cert *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "guard.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	certFile, keyFile = filepath.Join(dir, "listener.pem"), filepath.Join(dir, "listener-key.pem")
	must(t, os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	must(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600))
	cert, _ = x509.ParseCertificate(der)
	return certFile, keyFile, cert
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// childProcess records how the re-run CLI ended; exited closes when it does.
type childProcess struct {
	exited chan struct{}
	err    error
}

func (c *childProcess) running() bool {
	select {
	case <-c.exited:
		return false
	default:
		return true
	}
}

// waitPublicTLS accepts only the certificate generated for this test process.
func waitPublicTLS(ctx context.Context, addr string, roots *x509.CertPool, child *childProcess) error {
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		if !child.running() {
			return fmt.Errorf("guard exited during startup: %w", child.err)
		}
		d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 200 * time.Millisecond}, Config: &tls.Config{RootCAs: roots}}
		c, err := d.DialContext(ctx, "tcp", addr)
		if err == nil {
			c.Close()
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s did not serve the expected TLS certificate: %w", addr, ctx.Err())
		case <-child.exited:
			return fmt.Errorf("guard exited during startup: %w", child.err)
		case <-tick.C:
		}
	}
}

func TestPublicReadinessRejectsForeignListener(t *testing.T) {
	_, _, cert := listenerCert(t, t.TempDir())
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	for _, tlsServer := range []bool{false, true} {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Error("readiness sent an HTTP request to a foreign server")
		})
		var server *httptest.Server
		if tlsServer {
			server = httptest.NewTLSServer(handler)
		} else {
			server = httptest.NewServer(handler)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		err := waitPublicTLS(ctx, server.Listener.Addr().String(), roots, &childProcess{exited: make(chan struct{})})
		cancel()
		server.Close()
		if err == nil {
			t.Fatal("accepted foreign listener")
		}
	}
}

func TestPublicStartupRetriesOccupiedPort(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, cert := listenerCert(t, dir)
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("HTTP request reached occupied port") }))
	defer foreign.Close()
	attempts := 0
	sets := ruleSetsConfig(t, dir)
	source := func(proxyAddr, adminAddr string) string {
		return fmt.Sprintf("bootstrap: {group_actions: {'*': observe}}\nlisten: %s\nca_dir: %s\ntls: {cert_file: %s, key_file: %s}\nadmin: {listen: %s}\njournal: {dir: %s}\n", proxyAddr, filepath.Join(dir, "ca"), certFile, keyFile, adminAddr, filepath.Join(dir, "journal")) + sets
	}
	_, _, _ = startPublicProcess(t, cert, filepath.Join(dir, "config.yaml"), source, []string{"LLM_GUARD_PROXY_KEY=" + testProxyKey, "LLM_GUARD_ADMIN_KEY=" + testAdminKey}, func(attempt int) (string, string) {
		attempts++
		if attempt == 0 {
			return foreign.Listener.Addr().String(), freeAddr(t)
		}
		return freeAddr(t), freeAddr(t)
	})
	if attempts < 2 {
		t.Fatal("occupied port was accepted as ready")
	}
}

// startPublicProcess retries only a confirmed bind collision. Failed children
// are reaped before their stderr is read or another attempt is started.
func startPublicProcess(t *testing.T, cert *x509.Certificate, file string, source func(string, string) string, childEnv []string, addresses func(int) (string, string)) (string, string, *childProcess) {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	for attempt := 0; attempt < 3; attempt++ {
		proxyAddr, adminAddr := addresses(attempt)
		must(t, os.WriteFile(file, []byte(source(proxyAddr, adminAddr)), 0600))
		child := exec.Command(os.Args[0], "-test.run=^$")
		child.Env = append([]string{"LLM_GUARD_TEST_RUN_CONFIG=" + file}, childEnv...)
		var stderr strings.Builder
		child.Stderr = &stderr
		must(t, child.Start())
		proc := &childProcess{exited: make(chan struct{})}
		go func() { proc.err = child.Wait(); close(proc.exited) }()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		err := waitPublicTLS(ctx, proxyAddr, roots, proc)
		if err == nil {
			err = waitPublicTLS(ctx, adminAddr, roots, proc)
		}
		cancel()
		if err == nil {
			t.Cleanup(func() {
				_ = child.Process.Kill()
				<-proc.exited
				if t.Failed() {
					t.Log(stderr.String())
				}
			})
			return proxyAddr, adminAddr, proc
		}
		_ = child.Process.Kill()
		<-proc.exited
		if strings.Contains(stderr.String(), "address already in use") && attempt < 2 {
			continue
		}
		t.Fatalf("public startup: %v\n%s", err, stderr.String())
	}
	t.Fatal("public startup exhausted attempts")
	return "", "", nil
}

// rawConnect sends one CONNECT over TLS to the proxy and returns the status
// line with the connection, so a test can keep talking inside the tunnel.
func rawConnect(t *testing.T, proxyAddr string, roots *x509.CertPool, target, auth string) (string, *tls.Conn, *bufio.Reader) {
	t.Helper()
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", proxyAddr, &tls.Config{RootCAs: roots})
	must(t, err)
	c.SetDeadline(time.Now().Add(10 * time.Second))
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if auth != "" {
		req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(auth)) + "\r\n"
	}
	_, err = io.WriteString(c, req+"\r\n")
	must(t, err)
	r := bufio.NewReader(c)
	line, err := r.ReadString('\n')
	must(t, err)
	return strings.TrimSpace(line), c, r
}

func TestPublicMode(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, listener := listenerCert(t, dir)
	received := make(chan string, 4)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		received <- string(b)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"resp_1","status":"completed","output":[]}`)
	}))
	defer upstream.Close()
	upstreamCA := filepath.Join(dir, "upstream.pem")
	must(t, os.WriteFile(upstreamCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw}), 0600))
	upURL, _ := url.Parse(upstream.URL)

	caDir := filepath.Join(dir, "ca")
	sets := ruleSetsConfig(t, dir)
	file := filepath.Join(dir, "config.yaml")
	source := func(proxyAddr, adminAddr string) string {
		cfg := fmt.Sprintf("listen: %s\nca_dir: %s\ntls: {cert_file: %s, key_file: %s}\negress: {ports: [%s], allow_cidrs: ['127.0.0.1/32']}\n", proxyAddr, caDir, certFile, keyFile, upURL.Port())
		return cfg + fmt.Sprintf("journal: {dir: %s}\nadmin: {listen: %s}\n", filepath.Join(dir, "journal"), adminAddr) + sets
	}
	proxyAddr, adminAddr, proc := startPublicProcess(t, listener, file, source, []string{
		"SSL_CERT_FILE=" + upstreamCA, "SSL_CERT_DIR=" + t.TempDir(),
		"LLM_GUARD_PROJECT_KEY=" + base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"LLM_GUARD_PROXY_KEY=" + testProxyKey, "LLM_GUARD_ADMIN_KEY=" + testAdminKey,
	}, func(int) (string, string) { return freeAddr(t), freeAddr(t) })

	mitm, err := os.ReadFile(filepath.Join(caDir, "mitmproxy-ca-cert.pem"))
	must(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(listener)
	roots.AppendCertsFromPEM(mitm)
	client := func(proxyURL string) *http.Client {
		u, _ := url.Parse(proxyURL)
		tr := &http.Transport{Proxy: http.ProxyURL(u), TLSClientConfig: &tls.Config{RootCAs: roots}, DisableKeepAlives: true}
		return &http.Client{Transport: tr, Timeout: 20 * time.Second}
	}
	send := func(c *http.Client) (*http.Response, error) {
		return c.Post(upstream.URL+"/v1/responses", "application/json", strings.NewReader(`{"model":"m","input":"write to ada@lab.test"}`))
	}

	t.Run("authenticated tunnel masks through TLS in TLS", func(t *testing.T) {
		res, err := send(client("https://guard:" + testProxyKey + "@" + proxyAddr))
		must(t, err)
		res.Body.Close()
		got := <-received
		if res.StatusCode != 200 || strings.Contains(got, "ada@lab.test") || !strings.Contains(got, "[dlp:") {
			t.Fatalf("status %d, upstream got %s", res.StatusCode, got)
		}
	})
	t.Run("missing or wrong proxy key", func(t *testing.T) {
		for _, u := range []string{"https://" + proxyAddr, "https://guard:" + testAdminKey + "@" + proxyAddr} {
			if res, err := send(client(u)); err == nil {
				res.Body.Close()
				t.Fatalf("%s: request passed with status %d", u, res.StatusCode)
			} else if !strings.Contains(err.Error(), "Proxy Authentication Required") {
				t.Fatalf("%s: %v", u, err)
			}
		}
	})
	t.Run("egress policy", func(t *testing.T) {
		auth := "guard:" + testProxyKey
		for target, want := range map[string]string{
			adminAddr:                         "403",
			"169.254.169.254:" + upURL.Port(): "502",
			"[::1]:" + upURL.Port():           "502",
			"10.0.0.1:" + upURL.Port():        "502",
			"api.example:22":                  "403",
		} {
			line, c, _ := rawConnect(t, proxyAddr, roots, target, auth)
			c.Close()
			if !strings.Contains(line, " "+want+" ") {
				t.Errorf("CONNECT %s: %q, want %s", target, line, want)
			}
		}
		c, err := tls.Dial("tcp", proxyAddr, &tls.Config{RootCAs: roots})
		must(t, err)
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(c, "GET http://%s/api/v1/status HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", adminAddr, adminAddr, base64.StdEncoding.EncodeToString([]byte(auth)))
		res, err := http.ReadResponse(bufio.NewReader(c), nil)
		must(t, err)
		res.Body.Close()
		if res.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("absolute URL: %d", res.StatusCode)
		}
	})
	t.Run("plain HTTP to the TLS listener", func(t *testing.T) {
		c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
		must(t, err)
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", upURL.Host, upURL.Host)
		b, _ := io.ReadAll(c)
		if strings.Contains(string(b), "200 Connection") {
			t.Fatalf("plain HTTP reached the proxy: %q", b)
		}
	})
	t.Run("plain HTTP inside the tunnel keeps the guard alive", func(t *testing.T) {
		line, c, r := rawConnect(t, proxyAddr, roots, upURL.Host, "guard:"+testProxyKey)
		defer c.Close()
		if !strings.Contains(line, " 200 ") {
			t.Fatalf("CONNECT: %q", line)
		}
		fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", upURL.Host)
		io.ReadAll(r)
		time.Sleep(200 * time.Millisecond)
		if !proc.running() {
			<-proc.exited
			t.Fatalf("guard exited: %v", proc.err)
		}
	})
	t.Run("console", func(t *testing.T) {
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}, Timeout: 10 * time.Second}
		get := func(path, bearer string) (int, string) {
			req, _ := http.NewRequest("GET", "https://"+adminAddr+path, nil)
			if bearer != "" {
				req.Header.Set("Authorization", "Bearer "+bearer)
			}
			res, err := c.Do(req)
			must(t, err)
			defer res.Body.Close()
			b, _ := io.ReadAll(res.Body)
			return res.StatusCode, string(b)
		}
		if code, _ := get("/", ""); code != 200 {
			t.Fatalf("static: %d", code)
		}
		if code, _ := get("/api/status", ""); code != 401 {
			t.Fatalf("no key: %d", code)
		}
		if code, _ := get("/api/status", testProxyKey); code != 401 {
			t.Fatalf("proxy key on the console: %d", code)
		}
		if code, body := get("/api/status?schema=1&instance_id=local", testAdminKey); code != 200 || !strings.Contains(body, `"schema":1`) {
			t.Fatalf("admin key: %d %s", code, body)
		}
		res, err := c.Post("https://"+adminAddr+"/api/session", "application/json", strings.NewReader(`{"key":"`+testAdminKey+`"}`))
		must(t, err)
		res.Body.Close()
		if res.StatusCode != 204 || len(res.Cookies()) != 1 {
			t.Fatalf("sign-in: %d", res.StatusCode)
		}
		plain, err := http.Get("http://" + adminAddr + "/api/status")
		if err == nil {
			plain.Body.Close()
			if plain.StatusCode == 200 {
				t.Fatal("console answered plain HTTP")
			}
		}
	})
}

// runRefused expects run to fail during startup instead of serving.
func runRefused(t *testing.T, file string) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- run(file) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("run returned without error")
		}
		return err
	case <-time.After(15 * time.Second):
		t.Fatal("run started serving")
		return nil
	}
}

func TestPublicModeStartupChecks(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, _ := listenerCert(t, dir)
	base := fmt.Sprintf("listen: 127.0.0.1:0\nca_dir: %s\ntls: {cert_file: %s, key_file: %s}\nadmin: {listen: '127.0.0.1:0'}\n", filepath.Join(dir, "ca"), certFile, keyFile)
	project := base64.StdEncoding.EncodeToString(make([]byte, 32))
	zeros := strings.Repeat("00", 32)
	cases := []struct{ name, proxyKey, adminKey, want string }{
		{"no proxy key", "", testAdminKey, "LLM_GUARD_PROXY_KEY"},
		{"short proxy key", testProxyKey[:62], testAdminKey, "LLM_GUARD_PROXY_KEY"},
		{"no admin key", testProxyKey, "", "LLM_GUARD_ADMIN_KEY"},
		{"same keys", testProxyKey, testProxyKey, "must differ"},
		{"proxy key equals project key", zeros, testAdminKey, "must differ"},
		{"admin key equals project key", testProxyKey, zeros, "must differ"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "config.yaml")
			must(t, os.WriteFile(file, []byte(base+fmt.Sprintf("journal: {dir: %s}\n", filepath.Join(t.TempDir(), "journal"))), 0600))
			t.Setenv("LLM_GUARD_PROJECT_KEY", project)
			t.Setenv("LLM_GUARD_PROXY_KEY", c.proxyKey)
			t.Setenv("LLM_GUARD_ADMIN_KEY", c.adminKey)
			if err := runRefused(t, file); !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
	file := filepath.Join(t.TempDir(), "config.yaml")
	must(t, os.WriteFile(file, []byte("listen: 0.0.0.0:8443\nadmin: {listen: '127.0.0.1:9081'}\n"), 0600))
	if err := runRefused(t, file); !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("public listener without tls: %v", err)
	}
}
