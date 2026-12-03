package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lqqyt2423/go-mitmproxy/cert"
	"github.com/lqqyt2423/go-mitmproxy/internal/helper"
	log "github.com/sirupsen/logrus"
	"golang.org/x/net/http2"
)

// attackerListener hands intercepted connections to the attacker's HTTP
// server. Close ends Accept (net.ErrClosed), so closing the proxy stops the
// server goroutine and releases the proxy and its addons.
type attackerListener struct {
	connChan chan net.Conn
	closed   chan struct{}
	once     sync.Once
}

func (l *attackerListener) accept(conn net.Conn) {
	select {
	case l.connChan <- conn:
	case <-l.closed:
		conn.Close()
	}
}

func (l *attackerListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.connChan:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *attackerListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}
func (l *attackerListener) Addr() net.Addr { return nil }

type attackerConn struct {
	net.Conn
	connCtx *ConnContext
}

type attacker struct {
	proxy    *Proxy
	ca       cert.CA
	server   *http.Server
	h2Server *http2.Server
	client   *http.Client
	listener *attackerListener
	h2Mu     sync.Mutex
	h2Closed bool
	// The value records whether ServeConn has reached its first ConnState callback.
	h2Conns map[*tls.Conn]bool
	h2WG    sync.WaitGroup
}

func newAttacker(proxy *Proxy) (*attacker, error) {
	ca, err := newCa(proxy.Opts)
	if err != nil {
		return nil, err
	}

	a := &attacker{
		proxy:   proxy,
		h2Conns: make(map[*tls.Conn]bool),
		ca:      ca,
		client: &http.Client{
			Transport: &http.Transport{
				Proxy:              proxy.realUpstreamProxy(),
				DialContext:        proxy.dialer().DialContext,
				ForceAttemptHTTP2:  true,
				DisableCompression: true, // To get the original response from the server, set Transport.DisableCompression to true.
				TLSClientConfig: &tls.Config{
					InsecureSkipVerify: proxy.Opts.SslInsecure,
					KeyLogWriter:       helper.GetTlsKeyLogWriter(),
				},
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				// 禁止自动重定向
				return http.ErrUseLastResponse
			},
		},
		listener: &attackerListener{
			connChan: make(chan net.Conn),
			closed:   make(chan struct{}),
		},
	}

	a.server = &http.Server{
		Handler:           a,
		ReadHeaderTimeout: proxy.Opts.ReadHeaderTimeout,
		IdleTimeout:       proxy.Opts.IdleTimeout,
		ConnState: func(c net.Conn, state http.ConnState) {
			tc, ok := c.(*tls.Conn)
			if !ok {
				return
			}
			a.h2Mu.Lock()
			ready, exists := a.h2Conns[tc]
			reject := exists && !ready && a.h2Closed
			if exists {
				a.h2Conns[tc] = true
			}
			a.h2Mu.Unlock()
			// A connection starting during shutdown may miss ConfigureServer's GOAWAY snapshot. It has no requests yet.
			if reject {
				tc.Close()
			}
		},
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connContextKey, c.(*attackerConn).connCtx)
		},
	}

	a.h2Server = &http2.Server{
		MaxConcurrentStreams: 100, // todo: wait for remote server setting
	}

	// ConfigureServer also registers manually served H2 connections for GOAWAY.
	if err := http2.ConfigureServer(a.server, a.h2Server); err != nil {
		return nil, err
	}
	return a, nil
}

func newCa(opts *Options) (cert.CA, error) {
	newCaFunc := opts.NewCaFunc
	if newCaFunc != nil {
		return newCaFunc()
	}
	return cert.NewSelfSignCA(opts.CaRootPath)
}

func (a *attacker) start() error {
	if err := a.server.Serve(a.listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (a *attacker) serveConn(clientTlsConn *tls.Conn, connCtx *ConnContext) {
	connCtx.ClientConn.NegotiatedProtocol = clientTlsConn.ConnectionState().NegotiatedProtocol

	if connCtx.ClientConn.NegotiatedProtocol == "h2" && connCtx.ServerConn != nil {
		a.h2Mu.Lock()
		if a.h2Closed {
			a.h2Mu.Unlock()
			clientTlsConn.Close()
			return
		}
		a.h2Conns[clientTlsConn] = false
		a.h2WG.Add(1)
		a.h2Mu.Unlock()
		var dialed atomic.Bool
		tlsConn := connCtx.ServerConn.tlsConn
		connCtx.ServerConn.scheme = "https"
		connCtx.ServerConn.client = &http.Client{
			Transport: &http2.Transport{
				DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
					if dialed.Swap(true) {
						return nil, errPinnedTransport
					}
					return tlsConn, nil
				},
				DisableCompression: true,
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				// 禁止自动重定向
				return http.ErrUseLastResponse
			},
		}

		ctx := context.WithValue(context.Background(), connContextKey, connCtx)
		ctx, cancel := context.WithCancel(ctx)
		go func() {
			select {
			case <-connCtx.ClientConn.Conn.(*wrapClientConn).closeChan:
				cancel()
			case <-ctx.Done():
			}
		}()
		go func() {
			defer a.h2WG.Done()
			defer func() {
				cancel()
				clientTlsConn.Close()
				a.h2Mu.Lock()
				delete(a.h2Conns, clientTlsConn)
				a.h2Mu.Unlock()
			}()
			a.h2Server.ServeConn(clientTlsConn, &http2.ServeConnOpts{
				Context:    ctx,
				Handler:    a,
				BaseConfig: a.server,
			})
		}()
		return
	}

	a.listener.accept(&attackerConn{
		Conn:    clientTlsConn,
		connCtx: connCtx,
	})
}

func (a *attacker) ServeHTTP(res http.ResponseWriter, req *http.Request) {
	armBodyReadDeadline(res, req, a.proxy.Opts.IdleTimeout)
	// An HTTP/2 extended CONNECT (RFC 8441) opens a WebSocket inside a stream.
	// The WebSocket handler serves only HTTP/1.1 upgrades, so such a request
	// is refused before any addon or upstream write instead of reaching the
	// HTTP path as an unknown CONNECT. The h2 server advertises the protocol
	// only under GODEBUG=http2xconnect=1; without it the stream is reset.
	if req.Method == http.MethodConnect && req.Header.Get(":protocol") != "" {
		res.Header().Set("Content-Type", "application/json")
		res.WriteHeader(http.StatusNotImplemented)
		_, _ = res.Write([]byte(`{"reason":"extended_connect_unsupported"}`))
		return
	}
	if !requestTarget(res, req) {
		return
	}

	if isWebSocketUpgrade(req) {
		a.proxy.webSocketHandler.serve(res, req)
		return
	}

	a.attack(res, req)
}

func (a *attacker) initHttpDialFn(req *http.Request) {
	connCtx := req.Context().Value(connContextKey).(*ConnContext)
	connCtx.dialFn = func(ctx context.Context) error {
		addr := helper.CanonicalAddr(req.URL)
		scheme := strings.ToLower(req.URL.Scheme)
		c, err := a.proxy.getUpstreamConn(ctx, req)
		if err != nil {
			return err
		}
		proxy := a.proxy
		cw := &wrapServerConn{
			Conn:    c,
			proxy:   proxy,
			connCtx: connCtx,
		}

		var dialed atomic.Bool
		serverConn := newServerConn()
		serverConn.Conn = cw
		serverConn.Address = addr
		serverConn.scheme = scheme
		serverConn.client = &http.Client{
			Transport: &http.Transport{
				// Absolute-form HTTPS starts TLS over cw; DialContext never opens another socket.
				DialContext: func(ctx context.Context, network, dialAddr string) (net.Conn, error) {
					if !strings.EqualFold(dialAddr, addr) || dialed.Swap(true) {
						return nil, errPinnedTransport
					}
					return cw, nil
				},
				ForceAttemptHTTP2:  false, // disable http2
				DisableCompression: true,  // To get the original response from the server, set Transport.DisableCompression to true.
				TLSClientConfig: &tls.Config{
					MinVersion:         tls.VersionTLS12,
					InsecureSkipVerify: proxy.Opts.SslInsecure,
					KeyLogWriter:       helper.GetTlsKeyLogWriter(),
				},
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				// 禁止自动重定向
				return http.ErrUseLastResponse
			},
		}

		connCtx.ServerConn = serverConn
		for _, addon := range proxy.Addons {
			addon.ServerConnected(connCtx)
		}

		return nil
	}
}

// connectTLSName is the one TLS name of a tunnel: the CONNECT host.
// A ClientHello may omit SNI but may not name another host.
func connectTLSName(authority, sni string) (string, error) {
	host := strings.TrimSuffix(strings.ToLower((&url.URL{Host: authority}).Hostname()), ".")
	if host == "" {
		return "", errors.New("proxy: empty CONNECT TLS name")
	}
	if sni != "" && strings.TrimSuffix(strings.ToLower(sni), ".") != host {
		return "", fmt.Errorf("proxy: TLS SNI %q does not match CONNECT host %q", sni, host)
	}
	return host, nil
}

// send clientHello to server, server handshake
func (a *attacker) serverTlsHandshake(ctx context.Context, connCtx *ConnContext) error {
	if timeout := a.proxy.Opts.HandshakeTimeout; timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	proxy := a.proxy
	clientHello := connCtx.ClientConn.clientHello
	serverConn := connCtx.ServerConn
	name, err := connectTLSName(serverConn.Address, clientHello.ServerName)
	if err != nil {
		return err
	}

	serverTlsConfig := &tls.Config{
		InsecureSkipVerify: proxy.Opts.SslInsecure,
		KeyLogWriter:       helper.GetTlsKeyLogWriter(),
		ServerName:         name,
		MinVersion:         tls.VersionTLS12,
		NextProtos:         clientHello.SupportedProtos,
		// CurvePreferences:   clientHello.SupportedCurves, // todo: 如果打开会出错
	}
	if len(clientHello.SupportedVersions) > 0 {
		minVersion, maxVersion := uint16(0xffff), uint16(0)
		for _, v := range clientHello.SupportedVersions {
			if v < tls.VersionTLS12 || (v&0x0F0F == 0x0A0A && v&0xff == v>>8) { // skip old versions and GREASE
				continue
			}
			if v < minVersion {
				minVersion = v
			}
			if v > maxVersion {
				maxVersion = v
			}
		}
		if minVersion != 0xffff {
			serverTlsConfig.MinVersion = minVersion
			serverTlsConfig.MaxVersion = maxVersion
		}
	}
	serverTlsConn := tls.Client(serverConn.Conn, serverTlsConfig)
	serverConn.tlsConn = serverTlsConn
	if err := serverTlsConn.HandshakeContext(ctx); err != nil {
		return err
	}
	serverTlsState := serverTlsConn.ConnectionState()
	serverConn.tlsState = &serverTlsState
	for _, addon := range proxy.Addons {
		addon.TlsEstablishedServer(connCtx)
	}

	var dialed atomic.Bool
	serverConn.scheme = "https"
	serverConn.client = &http.Client{
		Transport: &http.Transport{
			DialContext: refuseDial,
			DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if dialed.Swap(true) {
					return nil, errPinnedTransport
				}
				return serverTlsConn, nil
			},
			ForceAttemptHTTP2:  true,
			DisableCompression: true, // To get the original response from the server, set Transport.DisableCompression to true.
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// 禁止自动重定向
			return http.ErrUseLastResponse
		},
	}

	return nil
}

func (a *attacker) initHttpsDialFn(req *http.Request) {
	connCtx := req.Context().Value(connContextKey).(*ConnContext)

	connCtx.dialFn = func(ctx context.Context) error {
		_, err := a.httpsDial(ctx, req)
		if err != nil {
			return err
		}
		if err := a.serverTlsHandshake(ctx, connCtx); err != nil {
			return err
		}
		return nil
	}
}

func (a *attacker) httpsDial(ctx context.Context, req *http.Request) (net.Conn, error) {
	proxy := a.proxy
	connCtx := req.Context().Value(connContextKey).(*ConnContext)

	plainConn, err := proxy.getUpstreamConn(ctx, req)
	if err != nil {
		return nil, err
	}

	serverConn := newServerConn()
	serverConn.Address = req.Host
	serverConn.Conn = &wrapServerConn{
		Conn:    plainConn,
		proxy:   proxy,
		connCtx: connCtx,
	}
	connCtx.ServerConn = serverConn
	for _, addon := range connCtx.proxy.Addons {
		addon.ServerConnected(connCtx)
	}

	return serverConn.Conn, nil
}

func (a *attacker) httpsTlsDial(ctx context.Context, cconn net.Conn, conn net.Conn) {
	ctx, cancel := context.WithTimeout(ctx, a.proxy.Opts.HandshakeTimeout)
	defer cancel()
	connCtx := cconn.(*wrapClientConn).connCtx
	log := log.WithFields(log.Fields{
		"in":   "Proxy.attacker.httpsTlsDial",
		"host": connCtx.ClientConn.Conn.RemoteAddr().String(),
	})

	var clientHello *tls.ClientHelloInfo
	clientHelloChan := make(chan *tls.ClientHelloInfo)
	serverTlsStateChan := make(chan *tls.ConnectionState)
	errChan1 := make(chan error, 1)
	errChan2 := make(chan error, 1)
	clientHandshakeDoneChan := make(chan struct{})

	clientTlsConn := tls.Server(cconn, &tls.Config{
		MinVersion:             tls.VersionTLS12,
		SessionTicketsDisabled: true, // 设置此值为 true ，确保每次都会调用下面的 GetConfigForClient 方法
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			clientHelloChan <- chi
			nextProtos := make([]string, 0)

			// wait server handshake finish
			select {
			case err := <-errChan2:
				return nil, err
			case serverTlsState := <-serverTlsStateChan:
				if serverTlsState.NegotiatedProtocol != "" {
					nextProtos = append([]string{serverTlsState.NegotiatedProtocol}, nextProtos...)
				}
			}

			name, err := connectTLSName(connCtx.ServerConn.Address, chi.ServerName)
			if err != nil {
				return nil, err
			}
			c, err := a.ca.GetCert(name)
			if err != nil {
				return nil, err
			}
			return &tls.Config{
				MinVersion:             tls.VersionTLS12,
				SessionTicketsDisabled: true,
				Certificates:           []tls.Certificate{*c},
				NextProtos:             nextProtos,
			}, nil

		},
	})
	go func() {
		if err := clientTlsConn.HandshakeContext(ctx); err != nil {
			errChan1 <- err
			return
		}
		close(clientHandshakeDoneChan)
	}()

	// get clientHello from client
	select {
	case err := <-errChan1:
		cconn.Close()
		conn.Close()
		log.Error(err)
		return
	case clientHello = <-clientHelloChan:
	}
	if _, err := connectTLSName(connCtx.ServerConn.Address, clientHello.ServerName); err != nil {
		errChan2 <- err
		cconn.Close()
		conn.Close()
		log.Error(err)
		return
	}
	connCtx.ClientConn.clientHello = clientHello

	if err := a.serverTlsHandshake(ctx, connCtx); err != nil {
		cconn.Close()
		conn.Close()
		errChan2 <- err
		log.Error(err)
		return
	}
	serverTlsStateChan <- connCtx.ServerConn.tlsState

	// wait client handshake finish
	select {
	case err := <-errChan1:
		cconn.Close()
		conn.Close()
		log.Error(err)
		return
	case <-clientHandshakeDoneChan:
	}

	cconn.SetReadDeadline(time.Time{})
	// will go to attacker.ServeHTTP
	a.serveConn(clientTlsConn, connCtx)
}

func (a *attacker) httpsLazyAttack(ctx context.Context, cconn net.Conn, req *http.Request) {
	ctx, cancel := context.WithTimeout(ctx, a.proxy.Opts.HandshakeTimeout)
	defer cancel()
	connCtx := cconn.(*wrapClientConn).connCtx
	log := log.WithFields(log.Fields{
		"in":   "Proxy.attacker.httpsLazyAttack",
		"host": connCtx.ClientConn.Conn.RemoteAddr().String(),
	})

	clientTlsConn := tls.Server(cconn, &tls.Config{
		MinVersion:             tls.VersionTLS12,
		SessionTicketsDisabled: true, // 设置此值为 true ，确保每次都会调用下面的 GetConfigForClient 方法
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			connCtx.ClientConn.clientHello = chi
			name, err := connectTLSName(req.Host, chi.ServerName)
			if err != nil {
				return nil, err
			}
			c, err := a.ca.GetCert(name)
			if err != nil {
				return nil, err
			}
			return &tls.Config{
				MinVersion:             tls.VersionTLS12,
				SessionTicketsDisabled: true,
				Certificates:           []tls.Certificate{*c},
				NextProtos:             []string{"http/1.1"}, // only support http/1.1
			}, nil
		},
	})
	if err := clientTlsConn.HandshakeContext(ctx); err != nil {
		cconn.Close()
		log.Error(err)
		return
	}

	cconn.SetReadDeadline(time.Time{})
	// will go to attacker.ServeHTTP
	a.initHttpsDialFn(req)
	a.serveConn(clientTlsConn, connCtx)
}

func (a *attacker) attack(res http.ResponseWriter, req *http.Request) {
	proxy := a.proxy

	log := log.WithFields(log.Fields{
		"in":     "Proxy.attacker.attack",
		"url":    req.URL,
		"method": req.Method,
	})

	delivery := &deliveryWriter{ResponseWriter: res}
	reply := func(response *Response, body io.Reader, announced []string, lateTrailers func() http.Header) {
		if response.Header != nil {
			for key, value := range response.Header {
				for _, v := range value {
					res.Header().Add(key, v)
				}
			}
		}
		if len(announced) > 0 {
			var missing []string
			for _, key := range announced {
				if response.Header == nil || len(response.Header.Values(key)) == 0 {
					missing = append(missing, key)
				}
			}
			if len(missing) > 0 {
				res.Header().Add("Trailer", strings.Join(missing, ", "))
			}
		}
		if response.close {
			res.Header().Set("Connection", "close")
		}
		res.WriteHeader(response.StatusCode)

		if body != nil {
			err := copyResponseStream(delivery, body)
			if err != nil {
				logErr(log, err)
				panic(http.ErrAbortHandler)
			}
		}
		if response.BodyReader != nil {
			err := copyResponseStream(delivery, response.BodyReader)
			if err != nil {
				logErr(log, err)
				panic(http.ErrAbortHandler)
			}
		}
		if len(response.Body) > 0 {
			_, err := delivery.Write(response.Body)
			if err != nil {
				logErr(log, err)
				panic(http.ErrAbortHandler)
			}
		}
		if delivery.written != delivery.confirmed || delivery.written == 0 {
			if err := delivery.FlushError(); err != nil {
				logErr(log, err)
				panic(http.ErrAbortHandler)
			}
		}
		if lateTrailers != nil {
			mergeTrailers(&response.Trailer, lateTrailers())
		}
		if len(response.Trailer) > 0 {
			for key, values := range response.Trailer {
				if len(values) == 0 {
					continue
				}
				tk := http.TrailerPrefix + http.CanonicalHeaderKey(key)
				for _, v := range values {
					res.Header().Add(tk, v)
				}
			}
		}
		delivery.complete = true
	}

	// when addons panic
	defer func() {
		if err := recover(); err != nil {
			if err == http.ErrAbortHandler {
				panic(err)
			}
			log.Warnf("Recovered: %v\n%s", err, debug.Stack())
		}
	}()

	f := newFlow()
	f.Request = newRequest(req)
	f.ConnContext = req.Context().Value(connContextKey).(*ConnContext)
	defer f.finish()
	defer func() {
		for _, addon := range proxy.Addons {
			if observer, ok := addon.(interface{ FlowFinished(*Flow, int64, bool) }); ok {
				observer.FlowFinished(f, delivery.confirmed, delivery.complete)
			}
		}
	}()

	f.ConnContext.FlowCount.Add(1)

	rawReqUrlHost := f.Request.URL.Host
	rawReqUrlScheme := f.Request.URL.Scheme

	// trigger addon event Requestheaders
	for _, addon := range proxy.Addons {
		addon.Requestheaders(f)
		if f.Response != nil {
			reply(f.Response, nil, nil, nil)
			return
		}
	}

	// Bound each body read, not the total upload or response duration.
	var body io.Reader = req.Body
	if req.Body != nil && req.Body != http.NoBody && req.ContentLength != 0 {
		idle := &idleBodyReader{src: req.Body, controller: http.NewResponseController(res), timeout: proxy.Opts.IdleTimeout, remaining: req.ContentLength}
		defer idle.release()
		body = idle
	}
	// Read request body
	var reqBody io.Reader = body
	if !f.Stream {
		reqBuf, r, err := helper.ReaderToBuffer(body, proxy.Opts.StreamLargeBodies)
		reqBody = r
		if err != nil {
			for _, addon := range proxy.Addons {
				addon.RequestError(f, err)
			}
			res.WriteHeader(502)
			return
		}

		if reqBuf == nil {
			log.Warnf("request body size >= %v\n", proxy.Opts.StreamLargeBodies)
			f.Stream = true
		} else {
			f.Request.Body = reqBuf

			// trigger addon event Request
			for _, addon := range proxy.Addons {
				addon.Request(f)
				if f.Response != nil {
					reply(f.Response, nil, nil, nil)
					return
				}
			}
			reqBody = bytes.NewReader(f.Request.Body)
		}
	}

	for _, addon := range proxy.Addons {
		reqBody = addon.StreamRequestModifier(f, reqBody)
		if f.Response != nil {
			reply(f.Response, nil, nil, nil)
			return
		}
	}

	proxyReqCtx := context.WithValue(req.Context(), proxyReqCtxKey, req)
	proxyReq, err := http.NewRequestWithContext(proxyReqCtx, f.Request.Method, f.Request.URL.String(), reqBody)
	if err != nil {
		for _, addon := range proxy.Addons {
			addon.RequestError(f, err)
		}
		res.WriteHeader(502)
		return
	}

	// Retain the original framing when a buffered prefix is rejoined to
	// the remaining input or when buffering inferred a chunked body's length.
	if f.Stream || len(req.TransferEncoding) > 0 {
		proxyReq.ContentLength = req.ContentLength
		proxyReq.TransferEncoding = append([]string(nil), req.TransferEncoding...)
	}

	for key, value := range f.Request.Header {
		for _, v := range value {
			proxyReq.Header.Add(key, v)
		}
	}

	useSeparateClient := f.UseSeparateClient
	if !useSeparateClient {
		if rawReqUrlHost != f.Request.URL.Host || rawReqUrlScheme != f.Request.URL.Scheme {
			useSeparateClient = true
		}
	}

	// A plain proxy connection carries requests to any host or scheme. Its pinned
	// upstream serves only the address and scheme it was dialed for.
	if !useSeparateClient && f.ConnContext.ServerConn != nil &&
		(!strings.EqualFold(f.ConnContext.ServerConn.Address, helper.CanonicalAddr(f.Request.URL)) ||
			(f.ConnContext.ServerConn.scheme != "" && !strings.EqualFold(f.ConnContext.ServerConn.scheme, f.Request.URL.Scheme))) {
		useSeparateClient = true
	}
	// An idle upstream may close while the downstream connection stays alive.
	// Redial through the controlled transport, never return a closed pinned socket.
	if !useSeparateClient && f.ConnContext.ServerConn != nil {
		if pinned, ok := f.ConnContext.ServerConn.Conn.(*wrapServerConn); ok {
			pinned.closeMu.Lock()
			useSeparateClient = pinned.closed
			pinned.closeMu.Unlock()
		}
	}

	var proxyRes *http.Response
	if useSeparateClient {
		proxyRes, err = a.client.Do(proxyReq)
	} else {
		if f.ConnContext.ServerConn == nil && f.ConnContext.dialFn != nil {
			if err := f.ConnContext.dialFn(req.Context()); err != nil {
				for _, addon := range proxy.Addons {
					addon.RequestError(f, err)
				}
				// Check for authentication failure
				if strings.Contains(err.Error(), "Proxy Authentication Required") {
					httpError(res, "", http.StatusProxyAuthRequired)
					return
				}
				res.WriteHeader(502)
				return
			}
		}
		proxyRes, err = f.ConnContext.ServerConn.client.Do(proxyReq)
	}
	if err != nil {
		logErr(log, err)
		for _, addon := range proxy.Addons {
			addon.RequestError(f, err)
		}
		res.WriteHeader(502)
		return
	}

	defer proxyRes.Body.Close()

	var announcedTrailers []string
	if len(proxyRes.Trailer) > 0 {
		announcedTrailers = make([]string, 0, len(proxyRes.Trailer))
		for k := range proxyRes.Trailer {
			announcedTrailers = append(announcedTrailers, http.CanonicalHeaderKey(k))
		}
		slices.Sort(announcedTrailers)
	}
	upstreamResp := &Response{
		StatusCode: proxyRes.StatusCode,
		Header:     proxyRes.Header,
		Trailer:    proxyRes.Trailer.Clone(),
		close:      proxyRes.Close,
	}
	f.Response = upstreamResp

	// trigger addon event Responseheaders
	for _, addon := range proxy.Addons {
		addon.Responseheaders(f)
		if f.Response.Body != nil {
			reply(f.Response, nil, nil, nil)
			return
		}
	}

	// Event streams are forwarded without buffering their bodies.
	if strings.Contains(f.Response.Header.Get("Content-Type"), "text/event-stream") {
		f.Stream = true
	}

	// Read response body
	var resBody io.Reader = proxyRes.Body
	if !f.Stream {
		resBuf, r, err := helper.ReaderToBuffer(proxyRes.Body, proxy.Opts.StreamLargeBodies)
		resBody = r
		if err != nil {
			for _, addon := range proxy.Addons {
				addon.RequestError(f, err)
			}
			res.WriteHeader(502)
			return
		}
		if resBuf == nil {
			log.Warnf("response body size >= %v\n", proxy.Opts.StreamLargeBodies)
			f.Stream = true
		} else {
			f.Response.Body = resBuf
			mergeTrailers(&f.Response.Trailer, proxyRes.Trailer)

			// trigger addon event Response
			for _, addon := range proxy.Addons {
				addon.Response(f)
			}
		}
	}

	for _, addon := range proxy.Addons {
		resBody = addon.StreamResponseModifier(f, resBody)
	}

	var lateTrailers func() http.Header
	var announced []string
	if f.Response == upstreamResp {
		announced = announcedTrailers
		if f.Stream {
			lateTrailers = func() http.Header { return proxyRes.Trailer }
		}
	}
	reply(f.Response, resBody, announced, lateTrailers)
}

func mergeTrailers(dst *http.Header, src http.Header) {
	for k, vv := range src {
		if len(vv) == 0 {
			continue
		}
		if *dst == nil {
			*dst = make(http.Header, len(src))
		}
		ck := http.CanonicalHeaderKey(k)
		if len((*dst)[ck]) == 0 {
			(*dst)[ck] = append([]string(nil), vv...)
		}
	}
}

func copyResponseStream(res http.ResponseWriter, r io.Reader) error {
	controller := http.NewResponseController(res)
	if r == nil {
		return nil
	}

	buf := make([]byte, 32*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			written, werr := res.Write(buf[:n])
			if werr != nil {
				return werr
			}
			if written != n {
				return io.ErrShortWrite
			}
			if err := controller.Flush(); err != nil {
				return err
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

// stopH2Admission serializes shutdown with registration before any Wait.
func (a *attacker) stopH2Admission() {
	a.h2Mu.Lock()
	a.h2Closed = true
	a.h2Mu.Unlock()
}

func (a *attacker) closeH2() {
	a.h2Mu.Lock()
	a.h2Closed = true
	conns := make([]*tls.Conn, 0, len(a.h2Conns))
	for c := range a.h2Conns {
		conns = append(conns, c)
	}
	a.h2Mu.Unlock()
	// Close outside the lock: connection callbacks belong to addons.
	// A forced stop must not wait for TLS close_notify writes to a stalled peer.
	for _, c := range conns {
		c.NetConn().Close()
	}
	a.h2WG.Wait()
}

// Shutdown on a.server initiates GOAWAY; wait for ServeConn to drain.
func (a *attacker) shutdownH2(ctx context.Context) error {
	a.stopH2Admission()
	done := make(chan struct{})
	go func() { a.h2WG.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		a.closeH2()
		return ctx.Err()
	}
}

// idleBodyReader keeps deadlines local to body reads. ResponseController applies
// them to one HTTP/2 stream, rather than to the shared connection.
// The mutex also prevents a transport's late body read from using a response
// writer after the handler has returned.
type idleBodyReader struct {
	src              io.Reader
	controller       *http.ResponseController
	timeout          time.Duration
	remaining        int64
	mu               sync.Mutex
	finished, failed bool
	nextRefresh      time.Time
	lastProgress     time.Time
	refreshTimer     *time.Timer
}

func (r *idleBodyReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	if r.controller != nil && !r.finished && !r.failed && r.nextRefresh.IsZero() {
		now := time.Now()
		r.lastProgress = now
		r.refresh(now)
	}
	r.mu.Unlock()
	n, err := r.src.Read(p)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.remaining >= 0 {
		r.remaining -= int64(n)
	}
	wasFinished := r.finished
	r.finished = r.finished || err == io.EOF || r.remaining == 0
	r.failed = r.failed || (err != nil && err != io.EOF)
	if r.controller != nil && !r.failed {
		if r.finished && !wasFinished {
			r.stopRefresh()
			// A completed body must not time out response generation or delivery.
			r.controller.SetReadDeadline(time.Time{})
		} else if !r.finished && n > 0 {
			now := time.Now()
			r.lastProgress = now
			if !now.Before(r.nextRefresh) {
				r.stopRefresh()
				r.refresh(now)
			} else if r.refreshTimer == nil {
				// Preserve progress within this window without an early timeout or
				// a deadline update for every network read.
				r.refreshTimer = time.AfterFunc(r.nextRefresh.Sub(now), r.flushProgress)
			}
		}
	}
	return n, err
}

func (r *idleBodyReader) release() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopRefresh()
	if !r.finished && !r.failed {
		// net/http may drain an unread tail after an early upstream response.
		// Bound that cleanup too; preserve an already expired deadline on failure.
		r.controller.SetReadDeadline(time.Now().Add(r.timeout))
	}
	r.controller = nil
}

// Early refusals may make net/http drain an unread body while writing headers
// or closing the request. Arm the deadline before any filter or addon can reply.
func armBodyReadDeadline(res http.ResponseWriter, req *http.Request, timeout time.Duration) {
	if req.Body != nil && req.Body != http.NoBody && req.ContentLength != 0 {
		http.NewResponseController(res).SetReadDeadline(time.Now().Add(timeout))
	}
}

// refresh is called under mu, at most once per quarter-timeout window.
func (r *idleBodyReader) refresh(now time.Time) {
	r.nextRefresh = now.Add(r.timeout / 4)
	r.controller.SetReadDeadline(r.lastProgress.Add(r.timeout))
}

func (r *idleBodyReader) stopRefresh() {
	if r.refreshTimer != nil {
		r.refreshTimer.Stop()
		r.refreshTimer = nil
	}
}

func (r *idleBodyReader) flushProgress() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.controller == nil || r.finished || r.failed {
		return
	}
	now := time.Now()
	// An already-running callback may have been superseded by a direct refresh.
	if now.Before(r.nextRefresh) {
		return
	}
	r.refreshTimer = nil
	r.refresh(now)
}
