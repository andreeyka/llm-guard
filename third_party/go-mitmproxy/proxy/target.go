package proxy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// requestTarget makes req.URL the absolute target the proxy delivers to,
// with scheme http or https only. A WebSocket upgrade may name ws or wss,
// which map to http and https. Inside a CONNECT tunnel the scheme and
// authority must match the tunnel. It answers refusals before addons run.
func requestTarget(res http.ResponseWriter, req *http.Request) bool {
	connCtx, _ := req.Context().Value(connContextKey).(*ConnContext)
	inTunnel := connCtx != nil && connCtx.Authority != ""
	want := "http"
	if inTunnel && connCtx.ClientConn.Tls {
		want = "https"
	}
	refuse := func(status int, reason string) bool {
		res.Header().Set("Content-Type", "application/json")
		res.WriteHeader(status)
		_, _ = res.Write([]byte(`{"reason":"` + reason + `"}`))
		return false
	}
	s := req.URL.Scheme
	if s == "" && inTunnel {
		s = want
	}
	switch s {
	case "ws", "wss":
		if !isWebSocketUpgrade(req) {
			return refuse(http.StatusBadRequest, "unsupported_scheme")
		}
		if s == "ws" {
			s = "http"
		} else {
			s = "https"
		}
	case "http", "https":
	default:
		return refuse(http.StatusBadRequest, "unsupported_scheme")
	}
	if inTunnel && s != want {
		return refuse(http.StatusMisdirectedRequest, "misdirected_request")
	}
	req.URL.Scheme = s
	if req.URL.Host == "" {
		req.URL.Host = req.Host
	}
	if !validAuthority(req.Host) || !validAuthority(req.URL.Host) {
		return refuse(http.StatusBadRequest, "invalid_authority")
	}
	if misdirected(req) {
		return refuse(http.StatusMisdirectedRequest, "misdirected_request")
	}
	return true
}

// validAuthority rejects port spellings that a dialer would interpret
// differently from the endpoint registry. An omitted port keeps its default;
// an explicit port must be a canonical decimal number in the TCP range.
func validAuthority(authority string) bool {
	u, err := url.Parse("//" + authority)
	if err != nil || u.Host != authority || u.Hostname() == "" || u.User != nil || strings.HasSuffix(authority, ":") {
		return false
	}
	port := u.Port()
	if port == "" {
		return true
	}
	if _, _, err := net.SplitHostPort(authority); err != nil {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == port
}

// A per-connection client may only reuse its pinned connection; a request
// needing another transport is a bug upstream.
var errPinnedTransport = errors.New("proxy: request does not match the pinned upstream connection")

func refuseDial(context.Context, string, string) (net.Conn, error) {
	return nil, errPinnedTransport
}
