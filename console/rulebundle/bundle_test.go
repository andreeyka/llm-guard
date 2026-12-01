package rulebundle

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/andreeyka/llm-guard/console/egress"
	"gopkg.in/yaml.v3"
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
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	proxyURL, _ := url.Parse(proxy.URL)
	for _, enabled := range []bool{false, true} {
		var src Source
		if err := yaml.Unmarshal([]byte(fmt.Sprintf("environment_proxy: %t", enabled)), &src); err != nil {
			t.Fatal(err)
		}
		var dialed string
		client := newClient(src, func(_, address string, _ syscall.RawConn) error {
			dialed = address
			if address == proxyURL.Host {
				return nil
			}
			return egress.ErrDestination
		})
		_, err := client.Get("https://192.0.2.1/bundle")
		client.CloseIdleConnections()
		if enabled {
			if dialed != proxyURL.Host {
				t.Fatalf("proxy opt-in dialed %q instead of %q: %v", dialed, proxyURL.Host, err)
			}
			select {
			case got := <-requests:
				if got != "CONNECT 192.0.2.1:443" {
					t.Fatal(got)
				}
			default:
				t.Fatal("proxy did not receive CONNECT")
			}
		} else if !errors.Is(err, egress.ErrDestination) || dialed != "192.0.2.1:443" {
			t.Fatalf("default dial=%q error=%v", dialed, err)
		}
	}
	// Proxy opt-in does not bypass the policy on the proxy socket itself.
	for _, private := range []bool{false, true} {
		client := newClient(Source{EnvironmentProxy: true, PrivateNetwork: private}, egress.Control(nil))
		_, err := client.Get("https://192.0.2.1/bundle")
		client.CloseIdleConnections()
		if !private {
			if !errors.Is(err, egress.ErrDestination) {
				t.Fatalf("private proxy accepted: %v", err)
			}
		} else {
			select {
			case got := <-requests:
				if got != "CONNECT 192.0.2.1:443" {
					t.Fatal(got)
				}
			default:
				t.Fatalf("private proxy not reached: %v", err)
			}
		}
	}

}
