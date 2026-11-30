package proxy

import (
	"context"
	"errors"
	"net"
	"net/http"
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
	if misdirected(req) {
		return refuse(http.StatusMisdirectedRequest, "misdirected_request")
	}
	return true
}

// A per-connection client may only reuse its pinned connection; a request
// needing another transport is a bug upstream.
var errPinnedTransport = errors.New("proxy: request does not match the pinned upstream connection")

func refuseDial(context.Context, string, string) (net.Conn, error) {
	return nil, errPinnedTransport
}
