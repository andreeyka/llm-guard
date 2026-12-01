package proxy

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
)

// plainHTTP decides whether a non-TLS stream inside a CONNECT tunnel may be
// HTTP. RFC 9112 lets a lenient server skip leading whitespace and split the
// request line on any of SP, HTAB, VT, FF or a bare CR, so a stream that may
// still become "whitespace, method token, separator" counts as HTTP. The
// bytes are read until that shape is decided, so neither the client's write
// boundaries nor the header size matter. Only a stream whose first
// significant byte is not a token byte, or whose first token ends a line,
// as an SSH banner does, keeps the raw tunnel.
func plainHTTP(c *wrapClientConn) (bool, error) {
	for n := 1; ; n++ {
		b, err := c.Peek(n)
		if errors.Is(err, bufio.ErrBufferFull) {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		i := 0
		for i < len(b) && (isSeparatorByte(b[i]) || b[i] == '\r' || b[i] == '\n') {
			i++
		}
		j := i
		for j < len(b) && isTokenByte(b[j]) {
			j++
		}
		switch {
		case j == len(b):
			continue
		case j == i:
			return false, nil
		case isSeparatorByte(b[j]):
			return true, nil
		case b[j] != '\r':
			return false, nil
		case j+1 < len(b):
			// A bare CR separates; CR LF ends a one-token line.
			return b[j+1] != '\n', nil
		}
	}
}

// isSeparatorByte reports whitespace a lenient server accepts between the
// parts of a request line, except CR, which depends on the next byte.
func isSeparatorByte(b byte) bool {
	return b == ' ' || b == '\t' || b == '\v' || b == '\f'
}

// isTokenByte reports an RFC 9110 tchar.
func isTokenByte(b byte) bool {
	switch {
	case 'a' <= b && b <= 'z', 'A' <= b && b <= 'Z', '0' <= b && b <= '9':
		return true
	}
	switch b {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}

// serveTunnel hands a non-TLS tunnel to the HTTP server when it may carry
// HTTP, where every request and WebSocket upgrade passes the addons whatever
// its header size. A stream that cannot be HTTP is copied only when raw
// tunnels are allowed.
func (e *entry) serveTunnel(cconn net.Conn, conn net.Conn, f *Flow, logger *log.Entry) {
	isHTTP, err := plainHTTP(cconn.(*wrapClientConn))
	if err != nil {
		cconn.Close()
		conn.Close()
		logger.Error(err)
		return
	}
	cconn.SetReadDeadline(time.Time{})
	if !isHTTP {
		if e.proxy.Opts.DenyRawTunnel {
			cconn.Close()
			conn.Close()
			logger.WithField("authority", f.ConnContext.Authority).Warn("raw tunnel denied")
			return
		}
		transfer(logger, conn, cconn)
		cconn.Close()
		conn.Close()
		return
	}
	var dialed atomic.Bool
	f.ConnContext.ServerConn.scheme = "http"
	f.ConnContext.ServerConn.client = &http.Client{
		Transport: &http.Transport{
			DialTLSContext: refuseDial,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if dialed.Swap(true) {
					return nil, errPinnedTransport
				}
				return conn, nil
			},
			ForceAttemptHTTP2:  false, // disable http2
			DisableCompression: true,  // To get the original response from the server, set Transport.DisableCompression to true.
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	e.proxy.attacker.listener.accept(&attackerConn{
		Conn:    cconn,
		connCtx: f.ConnContext,
	})
}

// misdirected reports a request inside a CONNECT tunnel whose Host or
// absolute URL names another authority than the tunnel. The request would be
// delivered to the tunnel's target while addons judged it by its Host, so it
// is answered 421 and never forwarded.
func misdirected(req *http.Request) bool {
	connCtx, _ := req.Context().Value(connContextKey).(*ConnContext)
	if connCtx == nil || connCtx.Authority == "" {
		return false
	}
	target := canonicalAuthority(connCtx.Authority, req.URL.Scheme)
	return canonicalAuthority(req.Host, req.URL.Scheme) != target || canonicalAuthority(req.URL.Host, req.URL.Scheme) != target
}

// canonicalAuthority lowercases the host, drops a final dot and adds the
// default port of the scheme when the authority has none.
func canonicalAuthority(authority, scheme string) string {
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		host, port = strings.TrimSuffix(strings.TrimPrefix(authority, "["), "]"), ""
	}
	if port == "" {
		port = "80"
		if scheme == "https" {
			port = "443"
		}
	}
	return net.JoinHostPort(strings.TrimSuffix(strings.ToLower(host), "."), port)
}
