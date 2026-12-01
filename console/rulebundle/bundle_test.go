package rulebundle

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/andreeyka/llm-guard/console/egress"
)

func TestFetchDefaultClientRefusesLoopback(t *testing.T) {
	src, _ := signed(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("unexpected request") }))
	defer srv.Close()
	src.Source = srv.URL
	if _, err := Fetch(t.Context(), nil, src, ""); !errors.Is(err, egress.ErrDestination) {
		t.Fatalf("got %v, want ErrDestination", err)
	}
}

func TestFetchRedirectLimit(t *testing.T) {
	for _, redirects := range []int{5, 6} {
		t.Run(fmt.Sprint(redirects), func(t *testing.T) {
			src, sig := signed(t)
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var step int
				fmt.Sscanf(r.URL.Path, "/%d", &step)
				if step < redirects {
					http.Redirect(w, r, fmt.Sprintf("/%d%s", step+1, map[bool]string{true: ".sig"}[strings.HasSuffix(r.URL.Path, ".sig")]), 302)
					return
				}
				if strings.HasSuffix(r.URL.Path, ".sig") {
					w.Write(sig)
				} else {
					fmt.Fprint(w, sample)
				}
			}))
			defer srv.Close()
			src.Source = srv.URL + "/0"
			_, err := Fetch(t.Context(), srv.Client(), src, "")
			if (err == nil) != (redirects == 5) {
				t.Fatalf("redirects=%d err=%v", redirects, err)
			}
		})
	}
}

func TestFetchStripsAuthorizationOnHostChange(t *testing.T) {
	client := newClient(Source{}, egress.Control(nil))
	for _, hosts := range [][]string{
		{"origin.test", "other.test"}, {"origin.test:443", "origin.test:444"},
		{"origin.test", "sub.origin.test"}, {"origin.test", "other.test", "origin.test"},
	} {
		var via []*http.Request
		for _, host := range hosts[:len(hosts)-1] {
			via = append(via, &http.Request{URL: &url.URL{Scheme: "https", Host: host}})
		}
		req := &http.Request{URL: &url.URL{Scheme: "https", Host: hosts[len(hosts)-1]}, Header: http.Header{"Authorization": []string{"Bearer secret"}}}
		if err := client.CheckRedirect(req, via); err != nil {
			t.Fatal(err)
		}
		if req.Header.Get("Authorization") != "" {
			t.Fatalf("credentials forwarded through %v", hosts)
		}
	}
}

func TestFetchDefaultClientRefusesLoopbackRedirect(t *testing.T) {
	src, sig := signed(t)
	targetCalls := 0
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetCalls++
		if strings.HasSuffix(r.URL.Path, ".sig") {
			w.Write(sig)
		} else {
			fmt.Fprint(w, sample)
		}
	}))
	defer target.Close()
	first := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL+r.URL.Path, 302) }))
	defer first.Close()
	src.Source = first.URL + "/team.yaml"
	firstURL, _ := url.Parse(first.URL)
	// Allow only the first test endpoint, then apply the real destination policy
	// to the redirected socket. This tests rejection after an accepted first hop.
	control := func(network, address string, conn syscall.RawConn) error {
		if address == firstURL.Host {
			return nil
		}
		return egress.Control(nil)(network, address, conn)
	}
	for _, private := range []bool{false, true} {
		src.PrivateNetwork = private
		client := newClient(src, control)
		transport := client.Transport.(*http.Transport)
		transport.TLSClientConfig = first.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		defer client.CloseIdleConnections()
		_, err := Fetch(t.Context(), client, src, "")
		if private {
			if err != nil || targetCalls != 2 {
				t.Fatalf("private fetch: %v, requests=%d", err, targetCalls)
			}
		} else if !errors.Is(err, egress.ErrDestination) || targetCalls != 0 {
			t.Fatalf("public fetch: %v, requests=%d", err, targetCalls)
		}
	}
}

const sample = "bundle: 1\nname: team\nversion: 'v1'\nfiles:\n  - name: x.yaml\n    content: |\n      version: 2\n      rules: []\n"

func signed(t *testing.T) (Source, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return Source{Source: "./team.yaml", PublicKey: "ed25519:" + base64.StdEncoding.EncodeToString(pub)}, []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(sample))))
}

func TestVerify(t *testing.T) {
	src, sig := signed(t)
	art, err := Verify(src, []byte(sample), sig)
	if err != nil || art.Bundle.Name != "team" || !bytes.Equal(art.Data, []byte(sample)) {
		t.Fatal(art, err)
	}
	other, _ := signed(t)
	if _, err := Verify(other, []byte(sample), sig); err == nil {
		t.Fatal("wrong key accepted")
	}
	if _, err := Verify(src, []byte(sample+"\n"), sig); err == nil {
		t.Fatal("changed bytes accepted")
	}
	if _, err := Verify(src, []byte(sample), nil); err == nil {
		t.Fatal("missing signature accepted")
	}
	src.InsecureUnsigned = true
	if _, err := Verify(src, []byte(sample), []byte{}); err == nil {
		t.Fatal("empty signature accepted")
	}
	if _, err := Verify(src, []byte(sample), nil); err != nil {
		t.Fatal(err)
	}
}

func TestEnvelope(t *testing.T) {
	for _, in := range []string{
		strings.Replace(sample, "bundle: 1", "bundle: 1.5", 1),
		strings.Replace(sample, "version: 'v1'", "version: null", 1),
		strings.Replace(sample, "  - name: x.yaml", "  - null\n  - name: x.yaml", 1),

		sample + "---\n", sample + "unknown: yes\n", strings.Replace(sample, "name: team", "name: ../escape", 1),
		strings.Replace(sample, "x.yaml", "../x.yaml", 1), strings.Replace(sample, "x.yaml", "console-rules.yaml", 1),
		strings.Replace(sample, "bundle: 1", "bundle: 2", 1), sample + "  - {name: x.yaml, content: more}\n",
	} {
		if _, err := Verify(Source{Source: "local", InsecureUnsigned: true}, []byte(in), nil); err == nil {
			t.Fatalf("accepted %q", in)
		}
	}
}

func TestFetchTLS(t *testing.T) {
	src, sig := signed(t)
	sigRequests := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/team.yaml":
			if r.Header.Get("If-None-Match") == `"first"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"first"`)
			fmt.Fprint(w, sample)
		case "/team.yaml.sig":
			sigRequests++
			w.Write(sig)
		case "/large":
			fmt.Fprint(w, strings.Repeat("x", MaxBytes+1))
		case "/unsafe":
			http.Redirect(w, r, "http://127.0.0.1/", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	src.Source = srv.URL + "/team.yaml"
	got, err := Fetch(context.Background(), srv.Client(), src, "")
	if err != nil || got.ETag != `"first"` || sigRequests != 1 {
		t.Fatal(got, err, sigRequests)
	}
	next, err := Fetch(context.Background(), srv.Client(), src, got.ETag)
	if err != nil || next != nil || sigRequests != 1 {
		t.Fatal(next, err, sigRequests)
	}
	for suffix, problem := range map[string]string{"/large": "превышает", "/unsafe": "перенаправление"} {
		src.Source = srv.URL + suffix
		if _, err := Fetch(context.Background(), srv.Client(), src, ""); err == nil || !strings.Contains(err.Error(), problem) {
			t.Fatal(suffix, err)
		}
	}
}

func TestUnsignedLocalOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "local.yaml")
	if err := os.WriteFile(path, []byte(sample), 0600); err != nil {
		t.Fatal(err)
	}
	src := Source{Source: path, InsecureUnsigned: true}
	if _, err := Fetch(context.Background(), nil, src, ""); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".sig", nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Fetch(context.Background(), nil, src, ""); err == nil {
		t.Fatal("ignored invalid signature")
	}
	for _, location := range []string{"https://example.com/rules", "http://example.com/rules", "file:///etc/test", ""} {
		src.Source = location
		if err := src.Validate(); err == nil {
			t.Fatal(location)
		}
	}
}

func TestGeneratedKeySignsExactBytes(t *testing.T) {
	private, public, err := GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := Sign(private, []byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(Source{Source: "rules.yaml", PublicKey: public}, []byte(sample), sig); err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(public, []byte(sample)); err == nil {
		t.Fatal("signed with a public key")
	}
	if _, err := Sign(private, []byte("not a bundle")); err == nil {
		t.Fatal("signed a malformed document")
	}
}

func TestEnvironmentProxyOptIn(t *testing.T) {
	// ProxyFromEnvironment caches process environment, so isolate this test.
	if os.Getenv("CO6_PROXY_TEST") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestEnvironmentProxyOptIn$", "-test.v")
		cmd.Env = append(os.Environ(), "CO6_PROXY_TEST=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	requests := make(chan string, 4)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Method + " " + r.Host
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("https_proxy", proxy.URL)
	t.Setenv("NO_PROXY", "10.1.2.3")
	t.Setenv("no_proxy", "10.1.2.3")
	for _, enabled := range []bool{false, true} {
		src := Source{Source: "https://192.0.2.1/bundle", EnvironmentProxy: enabled}
		client := newClient(src, egress.Control(nil))
		_, err := client.Get(src.Source)
		if enabled {
			select {
			case got := <-requests:
				if got != "CONNECT 192.0.2.1:443" {
					t.Fatal(got)
				}
			default:
				t.Errorf("trusted loopback proxy not reached without private_network: %v", err)
			}
		} else if !errors.Is(err, egress.ErrDestination) {
			t.Errorf("default request used proxy: %v", err)
		}
		// A direct request excluded by NO_PROXY must keep its destination check,
		// even when this client initially selected a trusted proxy.
		if _, err := client.Get("https://10.1.2.3/bundle"); !errors.Is(err, egress.ErrDestination) {
			t.Errorf("NO_PROXY destination was not rejected: %v", err)
		}
		client.CloseIdleConnections()
	}
	// Also cover a source that selects a direct connection from the start.
	src := Source{Source: "https://10.1.2.3/bundle", EnvironmentProxy: true}
	client := newClient(src, egress.Control(nil))
	defer client.CloseIdleConnections()
	if _, err := client.Get(src.Source); !errors.Is(err, egress.ErrDestination) {
		t.Fatalf("direct source: %v", err)
	}
}

func runIsolatedProxySubtest(t *testing.T, testName string) bool {
	t.Helper()
	if os.Getenv("CO6_PROXY_TEST") == testName {
		return true
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+testName+"$", "-test.v")
	cmd.Env = append(os.Environ(), "CO6_PROXY_TEST="+testName)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return false
}

func TestEnvironmentProxyRefusesNoProxyRedirectToProxyAddress(t *testing.T) {
	if !runIsolatedProxySubtest(t, "TestEnvironmentProxyRefusesNoProxyRedirectToProxyAddress") {
		return
	}
	var proxyAddr atomic.Value
	first := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Redirect directly to the proxy's own loopback host:port, which is in NO_PROXY.
		w.Header().Set("Connection", "close")
		http.Redirect(w, r, "https://"+proxyAddr.Load().(string)+"/secret", http.StatusFound)
	}))
	defer first.Close()
	firstURL, _ := url.Parse(first.URL)

	var accepted atomic.Int32
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			t.Errorf("unexpected non-CONNECT request: %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("proxy response writer does not implement Hijacker")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		upstream, err := net.Dial("tcp", firstURL.Host)
		if err != nil {
			t.Errorf("dial first server: %v", err)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		clientConn, _, err := hj.Hijack()
		if err != nil {
			upstream.Close()
			t.Errorf("hijack proxy connection: %v", err)
			return
		}
		defer clientConn.Close()
		defer upstream.Close()
		if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = io.Copy(upstream, clientConn)
			_ = upstream.Close()
		}()
		_, _ = io.Copy(clientConn, upstream)
		_ = clientConn.Close()
		<-done
	}))
	proxy.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			accepted.Add(1)
		}
	}
	proxy.Start()
	defer proxy.Close()
	proxyAddr.Store(proxy.Listener.Addr().String())

	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("https_proxy", proxy.URL)
	t.Setenv("NO_PROXY", "127.0.0.1")
	t.Setenv("no_proxy", "127.0.0.1")

	src := Source{Source: "https://192.0.2.1/bundle", EnvironmentProxy: true}
	client := newClient(src, egress.Control(nil))
	defer client.CloseIdleConnections()
	tlsCfg := first.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tlsCfg.ServerName = "127.0.0.1"
	client.Transport.(*envProxyRoundTripper).direct.TLSClientConfig = tlsCfg

	_, err := client.Get(src.Source)
	if !errors.Is(err, egress.ErrDestination) {
		t.Fatalf("NO_PROXY redirect to proxy host:port: got %v, want ErrDestination", err)
	}
	if got := accepted.Load(); got != 1 {
		t.Fatalf("expected only 1 connection (initial CONNECT) to proxy, got %d", got)
	}
}

func TestEnvironmentProxyUppercaseHostname(t *testing.T) {
	if !runIsolatedProxySubtest(t, "TestEnvironmentProxyUppercaseHostname") {
		return
	}
	requests := make(chan string, 2)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Method + " " + r.Host
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()
	_, port, err := net.SplitHostPort(proxy.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	upperProxy := "http://LOCALHOST:" + port
	t.Setenv("HTTPS_PROXY", upperProxy)
	t.Setenv("https_proxy", upperProxy)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	src := Source{Source: "https://192.0.2.1/bundle", EnvironmentProxy: true}
	client := newClient(src, egress.Control(nil))
	defer client.CloseIdleConnections()
	_, err = client.Get(src.Source)
	select {
	case got := <-requests:
		if got != "CONNECT 192.0.2.1:443" {
			t.Fatalf("unexpected proxy request %q", got)
		}
	default:
		t.Fatalf("uppercase proxy hostname %q was not reached: %v", upperProxy, err)
	}
}

func TestEnvironmentProxyNoProxyRedirectsToProxiedURL(t *testing.T) {
	if !runIsolatedProxySubtest(t, "TestEnvironmentProxyNoProxyRedirectsToProxiedURL") {
		return
	}
	requests := make(chan string, 2)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Method + " " + r.Host
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()

	first := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://192.0.2.1/bundle", http.StatusFound)
	}))
	defer first.Close()
	firstURL, _ := url.Parse(first.URL)

	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("https_proxy", proxy.URL)
	t.Setenv("NO_PROXY", "127.0.0.1")
	t.Setenv("no_proxy", "127.0.0.1")

	// Allow only the initial NO_PROXY test server directly; the loopback proxy
	// must only be reached via the per-request proxy dialer after the redirect.
	control := func(network, address string, conn syscall.RawConn) error {
		if address == firstURL.Host {
			return nil
		}
		return egress.Control(nil)(network, address, conn)
	}

	src := Source{Source: first.URL + "/start", EnvironmentProxy: true}
	client := newClient(src, control)
	defer client.CloseIdleConnections()
	client.Transport.(*envProxyRoundTripper).direct.TLSClientConfig = first.Client().Transport.(*http.Transport).TLSClientConfig.Clone()

	_, err := client.Get(src.Source)
	select {
	case got := <-requests:
		if got != "CONNECT 192.0.2.1:443" {
			t.Fatalf("unexpected proxy request %q", got)
		}
	default:
		t.Fatalf("redirect from NO_PROXY source did not reach proxy: %v", err)
	}
}
