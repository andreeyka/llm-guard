package proxy

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/net/http2"
)

// An HTTP/2 extended CONNECT (RFC 8441) never reaches the HTTP path. The h2
// server does not advertise it by default, so the stream is reset; with
// GODEBUG=http2xconnect=1 it is advertised, and the attacker refuses the
// request with a reason. The second case runs in a child process because the
// GODEBUG setting is read once, at init.
func TestExtendedConnectRefused(t *testing.T) {
	enabled := strings.Contains(os.Getenv("GODEBUG"), "http2xconnect=1")
	p, err := NewProxy(&Options{CaRootPath: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(p.attacker)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	tr := &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer tr.CloseIdleConnections()
	req, _ := http.NewRequest(http.MethodConnect, srv.URL+"/v1/responses", nil)
	req.Header.Set(":protocol", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	res, err := tr.RoundTrip(req)
	if !enabled {
		if err == nil {
			res.Body.Close()
			t.Fatalf("extended CONNECT answered %d without the setting", res.StatusCode)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestExtendedConnectRefused$", "-test.count=1")
		cmd.Env = append(os.Environ(), "GODEBUG=http2xconnect=1")
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "PASS") {
			t.Fatalf("with http2xconnect=1: %v\n%s", err, out)
		}
		return
	}
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusNotImplemented || !strings.Contains(string(body), "extended_connect_unsupported") {
		t.Fatalf("got %d %s", res.StatusCode, body)
	}
}
