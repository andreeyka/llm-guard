package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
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
		{"http://user:pass@h/", "", false, false, 400, "", "invalid_authority"},
		{"https://user@h/", "h:443", true, false, 400, "", "invalid_authority"},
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

func TestRequestTargetAuthorities(t *testing.T) {
	for _, tc := range []struct {
		authority string
		valid     bool
	}{
		{"API.example.com.:443", true}, {"api.example.com", true},
		{"[::1]:443", true}, {"[::1]", true}, {"[2001:db8::1]:65535", true},
		{"h:1", true}, {"h:0443", false}, {"h:080", false}, {"h:0", false},
		{"h:65536", false}, {"h:", false}, {"h:abc", false}, {"h:+443", false},
		{"[::1]:0443", false}, {"[::1]:", false},
		{"[0:0:0:0:0:0:0:1]", false}, {"[::ffff:127.0.0.1]", false},
		{"[2001:DB8::1]", false}, {"127.1", false}, {"0x7f.0.0.1", false},
		{"0177.0.0.1", false}, {"2130706433", false}, {"1.2.3.04", false},
		{"127.0.0.1.", false}, {"127.0.0.1", true},
		{"[127.0.0.1]", false}, {"[localhost]", false},
	} {
		for _, tunnel := range []bool{false, true} {
			for _, field := range []string{"Host", "URL.Host"} {
				t.Run(fmt.Sprintf("%s/tunnel=%v/%s", tc.authority, tunnel, field), func(t *testing.T) {
					r := httptest.NewRequest("GET", "https://h/", nil)
					r.Host, r.URL.Host = tc.authority, tc.authority
					if !tc.valid {
						if field == "Host" {
							r.URL.Host = "h"
						} else {
							r.Host = "h"
						}
					}
					cc := &ConnContext{ClientConn: &ClientConn{Tls: true}}
					if tunnel {
						cc.Authority = tc.authority
					}
					r = r.WithContext(context.WithValue(r.Context(), connContextKey, cc))
					w := httptest.NewRecorder()
					if ok := requestTarget(w, r); ok != tc.valid {
						t.Errorf("allowed=%v status=%d body=%s", ok, w.Code, w.Body)
					}
					if !tc.valid && (w.Code != 400 || !strings.Contains(w.Body.String(), "invalid_authority")) {
						t.Errorf("status=%d body=%s", w.Code, w.Body)
					}
				})
			}
		}
	}
}
