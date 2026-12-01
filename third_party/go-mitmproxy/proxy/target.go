package proxy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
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
	host, hostOK := normalizedAuthority(req.Host)
	target, targetOK := normalizedAuthority(req.URL.Host)
	if !hostOK || !targetOK {
		return refuse(http.StatusBadRequest, "invalid_authority")
	}
	req.Host, req.URL.Host = host, target
	if misdirected(req) {
		return refuse(http.StatusMisdirectedRequest, "misdirected_request")
	}
	return true
}

// normalizedAuthority rejects IP and port spellings a resolver may interpret
// differently from the registry. DNS case and a final dot are insignificant.
// Keep this contract aligned with console/endpoints; the root agreement test
// exercises both modules without making the fork depend on the console.
func normalizedAuthority(authority string) (string, bool) {
	for i := range len(authority) {
		if authority[i] >= 0x80 {
			return "", false
		}
	}
	u, err := url.Parse("//" + authority)
	if err != nil || u.Host != authority || u.Hostname() == "" || u.User != nil || strings.HasSuffix(authority, ":") {
		return "", false
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is4In6() || ip.String() != host || ip.Is6() != strings.HasPrefix(authority, "[") {
			return "", false
		}
	} else {
		host = strings.TrimSuffix(strings.ToLower(host), ".")
		if host == "" || strings.HasPrefix(authority, "[") || strings.Contains(host, ":") || numericHost(host) {
			return "", false
		}
	}
	port := u.Port()
	if port != "" {
		if _, _, err := net.SplitHostPort(authority); err != nil {
			return "", false
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return "", false
		}
		return net.JoinHostPort(host, port), true
	}
	if strings.HasPrefix(authority, "[") {
		return "[" + host + "]", true
	}
	return host, true
}

// numericHost identifies inet_aton-style addresses, not DNS names that merely
// contain a numeric label. Canonical dotted-quad addresses are checked first.
func numericHost(host string) bool {
	for _, part := range strings.Split(host, ".") {
		digits := "0123456789"
		if strings.HasPrefix(part, "0x") {
			part, digits = part[2:], "0123456789abcdef"
		}
		if part == "" || strings.Trim(part, digits) != "" {
			return false
		}
	}
	return true
}

// A per-connection client may only reuse its pinned connection; a request
// needing another transport is a bug upstream.
var errPinnedTransport = errors.New("proxy: request does not match the pinned upstream connection")

func refuseDial(context.Context, string, string) (net.Conn, error) {
	return nil, errPinnedTransport
}
