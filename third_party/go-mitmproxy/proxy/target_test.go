package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRequestTargetSchemes(t *testing.T) {
	for _, tc := range []struct {
		target, authority string
		tls, upgrade      bool
		status            int
		scheme, reason    string
	}{
		{"wss://h:443/", "h:443", true, true, 200, "https", ""},
		{"wss://h/", "h:443", true, true, 200, "https", ""},
		{"http://h:443/", "h:443", true, false, 421, "", "misdirected_request"},
		{"https://h:80/", "h:80", false, false, 421, "", "misdirected_request"},
		{"ws://h/", "h:443", true, false, 400, "", "unsupported_scheme"},
		{"ftp://h/", "h:443", true, false, 400, "", "unsupported_scheme"},
		{"ws://h/", "", false, true, 200, "http", ""},
		{"wss://h/", "", false, true, 200, "https", ""},
		{"/path", "h:443", true, false, 200, "https", ""},
		{"/path", "h:80", false, false, 200, "http", ""},
		{"https://other/", "h:443", true, false, 421, "", "misdirected_request"},
	} {
		t.Run(tc.target+tc.authority, func(t *testing.T) {
			r := httptest.NewRequest("GET", tc.target, nil)
			if strings.HasPrefix(tc.target, "/") {
				r.Host = tc.authority
			}
			if tc.upgrade {
				r.Header.Set("Connection", "Upgrade")
				r.Header.Set("Upgrade", "websocket")
			}
			r = r.WithContext(context.WithValue(r.Context(), connContextKey, &ConnContext{Authority: tc.authority, ClientConn: &ClientConn{Tls: tc.tls}}))
			w := httptest.NewRecorder()
			ok := requestTarget(w, r)
			if ok != (tc.status == 200) || w.Code != tc.status {
				t.Fatalf("allowed %v, status %d: %s", ok, w.Code, w.Body)
			}
			if ok && (r.URL.Scheme != tc.scheme || r.URL.Host == "") {
				t.Errorf("target %s", r.URL)
			}
			if tc.reason != "" && !strings.Contains(w.Body.String(), tc.reason) {
				t.Errorf("reason: %s", w.Body)
			}
		})
	}
}

func TestPinnedTransportRefusesSecondDial(t *testing.T) {
	var requests atomic.Int64
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1) }))
	defer s.Close()
	c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", s.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	a := &attacker{proxy: &Proxy{Opts: &Options{SslInsecure: true}}}
	cc := &ConnContext{ClientConn: &ClientConn{clientHello: &tls.ClientHelloInfo{}}, ServerConn: &ServerConn{Conn: c, Address: s.Listener.Addr().String()}}
	if err := a.serverTlsHandshake(t.Context(), cc); err != nil {
		t.Fatal(err)
	}
	tr := cc.ServerConn.client.Transport.(*http.Transport)
	defer tr.CloseIdleConnections()
	var pinnedCalls atomic.Int64
	tr.DialTLSContext = func(context.Context, string, string) (net.Conn, error) {
		pinnedCalls.Add(1)
		return nil, errors.New("unexpected pinned dial")
	}
	r, _ := http.NewRequestWithContext(t.Context(), "GET", "http://"+s.Listener.Addr().String(), nil)
	res, err := cc.ServerConn.client.Do(r)
	if res != nil {
		res.Body.Close()
	}
	if !errors.Is(err, errPinnedTransport) {
		t.Errorf("got %v, want pinned transport refusal", err)
	}
	if pinnedCalls.Load() != 0 || requests.Load() != 0 {
		t.Fatal("wrong transport reached upstream")
	}
}
