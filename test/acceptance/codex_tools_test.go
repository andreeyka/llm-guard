//go:build acceptance

package acceptance

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/andreeyka/llm-guard/console/policyctl/policyctltest"
	"gopkg.in/yaml.v3"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// consoleKey opens the journal console of the proxy under test.
const consoleKey = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func write(t *testing.T, path, src string, mode os.FileMode) {
	t.Helper()
	must(t, os.WriteFile(path, []byte(src), mode))
}
func dir(t *testing.T, path string) string { t.Helper(); must(t, os.MkdirAll(path, 0700)); return path }
func port(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skipf("native loopback unavailable: %v", err)
	}
	must(t, err)
	defer l.Close()
	return l.Addr().String()
}

func fixtureServer(t *testing.T, tmp string, handler http.Handler) (*httptest.Server, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: logicalHost}, DNSNames: []string{logicalHost}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	crt, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	must(t, err)
	path := filepath.Join(tmp, "provider-ca.pem")
	must(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: crt}), 0600))
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{crt}, PrivateKey: private}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server, path
}

// The guard's only upstream route maps one reserved DNS name to the TLS fixture.
// The Codex client must use the guard's proxy listener to reach this logical URL.
func fixtureRoute(t *testing.T, destination string) (string, *atomic.Int64) {
	t.Helper()
	var count atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.Host != logicalHost+":443" {
			http.Error(w, "destination outside local fixture", http.StatusForbidden)
			return
		}
		remote, err := net.DialTimeout("tcp", destination, time.Second)
		if err != nil {
			http.Error(w, "fixture offline", 502)
			return
		}
		defer remote.Close()
		client, buffer, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		count.Add(1)
		if _, err = buffer.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		if err = buffer.Flush(); err != nil {
			return
		}
		done := make(chan struct{})
		go func() { io.Copy(remote, buffer); remote.Close(); close(done) }()
		io.Copy(client, remote)
		client.Close()
		<-done
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &count
}

func TestCodexLocalExecSynthetic(t *testing.T) {
	addr := port(t)
	admin := port(t)
	codex, e := exec.LookPath("codex")
	if e != nil {
		t.Skipf("Codex CLI unavailable: %v", e)
	}
	tmp := t.TempDir()
	work := dir(t, filepath.Join(tmp, "repo"))
	// Codex refuses to create execution helper aliases under the OS temporary
	// directory. Use a fresh private profile next to the test and remove it on exit.
	profile, e := os.MkdirTemp(".", ".synthetic-codex-profile-")
	must(t, e)
	profile, e = filepath.Abs(profile)
	must(t, e)
	t.Cleanup(func() {
		if err := os.RemoveAll(profile); err != nil {
			t.Error(err)
		}
	})
	clientEnv := []string{"PATH=/usr/bin:/bin", "HOME=" + tmp, "CODEX_HOME=" + profile, "SHELL=/bin/bash", "GIT_CONFIG_NOSYSTEM=1", "LANG=C.UTF-8", "TERM=dumb", "DO_NOT_TRACK=1"}
	ver := exec.Command(codex, "--version")
	ver.Env = clientEnv
	v, err := ver.CombinedOutput()
	must(t, err)
	t.Log(strings.TrimSpace(string(v)))
	// Use model metadata installed with this CLI so its advertised local tool is deterministic.
	catalog := exec.Command(codex, "debug", "models", "--bundled")
	catalog.Env = clientEnv
	bundle, e := catalog.Output()
	must(t, e)
	catalogPath := filepath.Join(tmp, "bundled-models.json")
	must(t, os.WriteFile(catalogPath, bundle, 0600))
	git := exec.Command("git", "init", "--quiet", work)
	git.Env = clientEnv
	must(t, git.Run())
	write(t, filepath.Join(work, "fixture.log"), "owner="+userAddress+" reviewer="+reviewer+"\n", 0600)
	// Codex prepends its bundled rg to PATH. Address the observer explicitly,
	// then forward exactly the recorded arguments to the real local rg.
	write(t, filepath.Join(work, ".synthetic-rg"), "#!/bin/sh\nprintf '%s\\n' \"$@\" > .synthetic-argv || exit 1\nexec rg \"$@\"\n", 0700)

	simulator := &upstream{t: t}
	server, providerCA := fixtureServer(t, tmp, simulator)
	route, connections := fixtureRoute(t, server.Listener.Addr().String())
	guardBin := os.Getenv("LLM_GUARD_TEST_BINARY")
	if guardBin == "" {
		guardBin = filepath.Join(tmp, "llm-guard")
		build := exec.Command("go", "build", "-o", guardBin, "./cmd/llm-guard")
		build.Dir = filepath.Join("..", "..")
		if out, e := build.CombinedOutput(); e != nil {
			t.Fatalf("build guard: %v\n%s", e, out)
		}
	} else {
		guardBin, e = filepath.Abs(guardBin)
		must(t, e)
	}
	ca := filepath.Join(tmp, "proxy-ca")
	routes := dir(t, filepath.Join(tmp, "endpoints"))
	config := filepath.Join(tmp, "config.yaml")
	write(t, filepath.Join(routes, "synthetic.yaml"), "endpoints:\n  - id: test-codex\n    url: https://"+logicalHost+"/v1/responses\n    format: openai-responses\n", 0600)
	subs, e := policyctltest.WriteBuiltin(filepath.Join(tmp, "rulesets"))
	must(t, e)
	sets, e := yaml.Marshal(map[string]any{"data_dir": filepath.Join(tmp, "data"), "rulesets": subs})
	must(t, e)
	write(t, config, fmt.Sprintf("listen: %q\nadmin: {listen: %q}\nca_dir: %q\njournal: {dir: %q, store_originals: true}\nendpoints: {extra_dir: %q}\nbootstrap: {on_unsupported: block}\ntrusted_client: synthetic\n", addr, admin, ca, filepath.Join(tmp, "journal"), routes)+string(sets), 0600)
	var key [32]byte
	for i := range key {
		key[i] = byte(i)
	}
	guard := exec.Command(guardBin, "-config", config)
	guard.Dir = tmp
	guard.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + tmp, "HTTPS_PROXY=" + route, "HTTP_PROXY=" + route, "SSL_CERT_FILE=" + providerCA, "SSL_CERT_DIR=" + dir(t, filepath.Join(tmp, "cert-dir")), "LLM_GUARD_PROJECT_KEY=" + base64.StdEncoding.EncodeToString(key[:]), "LLM_GUARD_ADMIN_KEY=" + consoleKey}
	logFile, e := os.Create(filepath.Join(tmp, "guard.log"))
	must(t, e)
	defer logFile.Close()
	guard.Stdout, guard.Stderr = logFile, logFile
	must(t, guard.Start())
	defer func() {
		guard.Process.Signal(syscall.SIGTERM)
		done := make(chan struct{})
		go func() { guard.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			guard.Process.Kill()
			<-done
		}
		if t.Failed() {
			b, _ := os.ReadFile(logFile.Name())
			t.Logf("guard: %s", b)
		}
	}()
	browser := &http.Client{Transport: &http.Transport{}, Timeout: 2 * time.Second}
	defer browser.CloseIdleConnections()
	get := func(path string, v any) bool {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		path += sep + "schema=1&instance_id=local"
		req, err := http.NewRequest("GET", "http://"+admin+path, nil)
		if err != nil {
			return false
		}
		// Model L: the console needs its key on loopback too.
		req.Header.Set("Authorization", "Bearer "+consoleKey)
		res, err := browser.Do(req)
		if err != nil {
			return false
		}
		defer res.Body.Close()
		return res.StatusCode == 200 && json.NewDecoder(res.Body).Decode(v) == nil
	}
	eventually := func(msg string, f func() bool) {
		t.Helper()
		deadline := time.Now().Add(12 * time.Second)
		for !f() {
			if time.Now().After(deadline) {
				t.Fatal(msg)
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	eventually("guard startup timeout", func() bool { var status obj; return get("/api/status", &status) })
	mitmCA := filepath.Join(ca, "mitmproxy-ca-cert.pem")
	_, e = os.Stat(mitmCA)
	must(t, e)
	clientEnv = append(clientEnv, "HTTPS_PROXY=http://"+addr, "HTTP_PROXY=http://"+addr, "ALL_PROXY=http://"+addr, "NO_PROXY=", "CODEX_CA_CERTIFICATE="+mitmCA, "SSL_CERT_FILE="+mitmCA, "SYNTHETIC_API_KEY=synthetic-test-only")
	output := filepath.Join(tmp, "final.txt")
	args := []string{"exec", "--ephemeral", "--ignore-user-config", "--ignore-rules", "--skip-git-repo-check", "-C", work, "--sandbox", "workspace-write", "-m", "gpt-5.5", "-c", "model_catalog_json=" + strconv.Quote(catalogPath), "-c", `model_provider="synthetic"`, "-c", `model_providers.synthetic.name="Synthetic"`, "-c", `model_providers.synthetic.wire_api="responses"`, "-c", `model_providers.synthetic.base_url="https://` + logicalHost + `/v1"`, "-c", `model_providers.synthetic.env_key="SYNTHETIC_API_KEY"`, "-c", "model_providers.synthetic.supports_websockets=false", "-c", "model_providers.synthetic.request_max_retries=0", "-c", "model_providers.synthetic.stream_max_retries=0", "-c", `approval_policy="never"`, "-c", "allow_login_shell=false", "-c", `shell_environment_policy.inherit="all"`, "--disable", "apps", "--disable", "hooks", "--disable", "code_mode", "-c", "analytics.enabled=false", "-c", `feedback.enabled=false`, "-o", output, "Search fixture.log for " + userAddress + " using exec_command."}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	client := exec.CommandContext(ctx, codex, args...)
	client.Dir = work
	client.Env = clientEnv
	if out, e := client.CombinedOutput(); e != nil {
		t.Fatalf("Codex run: %v\n%s", e, out)
	}
	final, e := os.ReadFile(output)
	must(t, e)
	if strings.TrimSpace(string(final)) != finalText {
		t.Fatalf("unexpected final text %q", final)
	}
	argv, e := os.ReadFile(filepath.Join(work, ".synthetic-argv"))
	must(t, e)
	if string(argv) != "-F\n--\n"+userAddress+"\nfixture.log\n" {
		t.Fatalf("local rg received %q", argv)
	}
	simulator.mu.Lock()
	count, ownerToken, newToken, peer := simulator.requests, simulator.owner, simulator.peerMarker, simulator.peer
	simulator.mu.Unlock()
	if count != 2 || connections.Load() == 0 || peer == "" || newToken == "" {
		t.Fatalf("route missing: calls=%d connections=%d peer=%s", count, connections.Load(), peer)
	}
	t.Logf("TLS/HTTP Responses SSE, proxy upstream tunnels=%d, Responses requests=%d, local provider peer=%s", connections.Load(), count, peer)
	var flows struct {
		Items []struct{ ID, Endpoint string }
	}
	eventually("two AI flows were not recorded", func() bool { return get("/api/flows", &flows) && len(flows.Items) == 2 })
	var toolCall, toolResult bool
	for _, flow := range flows.Items {
		var detail struct{ Hits []struct{ Direction string } }
		var sent, received, client struct{ Body struct{ Text string } }
		path := "flow=" + url.QueryEscape(flow.ID) + "&reveal=true"
		if flow.Endpoint != "test-codex" || !get("/api/flow?"+path, &detail) ||
			!get("/api/flow-body?"+path+"&kind=sent_request", &sent) || !get("/api/flow-body?"+path+"&kind=received_response", &received) ||
			!get("/api/flow-body?"+path+"&kind=client_response", &client) {
			t.Fatal("wrong journal flow", flow)
		}
		if strings.Contains(sent.Body.Text, reviewer) || strings.Contains(sent.Body.Text, userAddress) {
			t.Fatal("plaintext in sent-request journal side")
		}
		for _, h := range detail.Hits {
			if h.Direction == "response" && strings.Contains(received.Body.Text, ownerToken) && strings.Contains(client.Body.Text, userAddress) {
				toolCall = true
			}
			if h.Direction == "request" && strings.Contains(sent.Body.Text, newToken) {
				toolResult = true
			}
		}
	}
	if !toolCall || !toolResult {
		t.Fatalf("journal tool call=%t result=%t", toolCall, toolResult)
	}
}

func TestSyntheticUpstreamExchange(t *testing.T) {
	s := &upstream{t: t}
	tokens := []string{"[dlp:login:7P-l_po_]@[dlp:domain:O88xZYid]", "[dlp:login:PeerLog2]@[dlp:domain:PeerDom2]"}
	for i, input := range [][]obj{{{"role": "user", "content": "Search fixture.log for " + tokens[0]}}, {{"type": "function_call_output", "call_id": "call_search", "output": "owner=" + tokens[0] + " reviewer=" + tokens[1]}}} {
		b, _ := json.Marshal(obj{"input": input, "stream": true, "tools": []obj{{"name": "exec_command"}}})
		req := httptest.NewRequest("POST", "https://"+logicalHost+"/v1/responses", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer synthetic-test-only")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "event: response.completed") {
			t.Fatalf("turn %d: %d %s", i, rec.Code, rec.Body.String())
		}
	}
}
