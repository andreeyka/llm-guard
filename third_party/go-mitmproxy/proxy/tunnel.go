package proxy

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"

	log "github.com/sirupsen/logrus"
)

// plainHTTP decides whether a non-TLS stream inside a CONNECT tunnel may be
// HTTP. An HTTP server reads a request line as optional empty lines, a method
// token and a space, so the bytes up to the first one outside that shape
// decide. The decision never depends on how the client split its writes or
// on the header length: it reads until the shape is broken. Anything that
// can still become a request line counts as HTTP, so a doubtful stream goes
// to the HTTP server and its addons, never to the raw tunnel.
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
		for i < len(b) && (b[i] == '\r' || b[i] == '\n') {
			i++
		}
		j := i
		for j < len(b) && isTokenByte(b[j]) {
			j++
		}
		if j < len(b) {
			return j > i && b[j] == ' ', nil
		}
	}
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
// its header size. Only a stream that cannot be HTTP is copied as is.
func (e *entry) serveTunnel(cconn net.Conn, conn net.Conn, f *Flow, logger *log.Entry) {
	isHTTP, err := plainHTTP(cconn.(*wrapClientConn))
	if err != nil {
		cconn.Close()
		conn.Close()
		logger.Error(err)
		return
	}
	if !isHTTP {
		transfer(logger, conn, cconn)
		cconn.Close()
		conn.Close()
		return
	}
	f.ConnContext.ServerConn.client = &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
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
