package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"syscall"
	"time"

	"github.com/lqqyt2423/go-mitmproxy/cert"
	"github.com/lqqyt2423/go-mitmproxy/internal/helper"
	log "github.com/sirupsen/logrus"
)

type Options struct {
	// DenyRawTunnel closes a tunnel carrying neither TLS nor HTTP instead of copying it raw.
	DenyRawTunnel       bool
	DisableSSERecording bool
	Debug               int
	Addr                string
	StreamLargeBodies   int64 // 当请求或响应体大于此字节时，转为 stream 模式
	SslInsecure         bool
	CaRootPath          string
	NewCaFunc           func() (cert.CA, error) //创建 Ca 的函数
	Upstream            string
	LogFilePath         string // Path to write logs to file
	// TLSConfig, when set, makes the entry listener accept TLS (an HTTPS proxy).
	TLSConfig *tls.Config
	// DialControl vets every upstream connection after name resolution.
	DialControl func(network, address string, c syscall.RawConn) error
	// ReadHeaderTimeout bounds entry TLS and headers on entry/intercepted HTTP connections.
	ReadHeaderTimeout time.Duration
	// IdleTimeout bounds idle keep-alive and individual request-body reads, never response duration.
	IdleTimeout time.Duration
	// HandshakeTimeout bounds CONNECT protocol detection and TLS handshakes.
	HandshakeTimeout time.Duration
}

type Proxy struct {
	Opts    *Options
	Version string
	Addons  []Addon

	entry            *entry
	attacker         *attacker
	webSocketHandler *webSocketHandler
	shouldIntercept  func(req *http.Request) bool              // req is received by proxy.server
	upstreamProxy    func(req *http.Request) (*url.URL, error) // req is received by proxy.server, not client request
	authProxy        func(res http.ResponseWriter, req *http.Request) (bool, error)
	entryFilter      func(res http.ResponseWriter, req *http.Request) bool
}

// proxy.server req context key
var proxyReqCtxKey = new(struct{})

// Version is the release version of the proxy library.
var Version = "1.9.5"

func NewProxy(opts *Options) (*Proxy, error) {
	if opts.DialControl != nil && opts.Upstream != "" {
		return nil, errors.New("proxy: Upstream cannot be combined with DialControl: the upstream proxy resolves and dials the destination")
	}
	if opts.ReadHeaderTimeout <= 0 {
		opts.ReadHeaderTimeout = 30 * time.Second
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = 2 * time.Minute
	}
	if opts.HandshakeTimeout <= 0 {
		opts.HandshakeTimeout = 30 * time.Second
	}
	if opts.StreamLargeBodies <= 0 {
		opts.StreamLargeBodies = 1024 * 1024 * 5 // default: 5mb
	}

	proxy := &Proxy{
		Opts:    opts,
		Version: Version,
		Addons:  make([]Addon, 0),
	}

	proxy.entry = newEntry(proxy)

	attacker, err := newAttacker(proxy)
	if err != nil {
		return nil, err
	}
	proxy.attacker = attacker

	proxy.webSocketHandler = newWebSocketHandler(proxy)

	return proxy, nil
}

func (proxy *Proxy) AddAddon(addon Addon) {
	proxy.Addons = append(proxy.Addons, addon)
}

func (proxy *Proxy) Start() error {
	go func() {
		if err := proxy.attacker.start(); err != nil {
			log.Error(err)
		}
	}()
	return proxy.entry.start()
}

// Serve is Start on a listener the caller opened, so the proxy accepts on
// it without the gap between choosing a free port and listening on it.
func (proxy *Proxy) Serve(ln net.Listener) error {
	go func() {
		if err := proxy.attacker.start(); err != nil {
			log.Error(err)
		}
	}()
	return proxy.entry.serve(ln)
}

// Close stops the HTTP servers and forcibly closes intercepted HTTP/2 connections.
func (proxy *Proxy) Close() error {
	proxy.attacker.closeH2()
	err := proxy.entry.close()
	if e := proxy.attacker.server.Close(); err == nil {
		err = e
	}
	return err
}

// Shutdown drains both HTTP servers and intercepted HTTP/2 connections.
// On context expiry it closes remaining HTTP/2 connections; callers should
// also call Close to force outstanding HTTP/1.1 requests to stop.
func (proxy *Proxy) Shutdown(ctx context.Context) error {
	proxy.attacker.stopH2Admission()
	// Initiate both shutdowns together so GOAWAY does not wait for entry requests.
	results := make(chan error, 2)
	go func() { results <- proxy.entry.shutdown(ctx) }()
	go func() { results <- proxy.attacker.server.Shutdown(ctx) }()
	var err error
	for range 2 {
		if e := <-results; err == nil {
			err = e
		}
	}
	if e := proxy.attacker.shutdownH2(ctx); err == nil {
		err = e
	}
	return err
}

func (proxy *Proxy) GetCertificate() x509.Certificate {
	return *proxy.attacker.ca.GetRootCA()
}

func (proxy *Proxy) GetCertificateByCN(commonName string) (*tls.Certificate, error) {
	return proxy.attacker.ca.GetCert(commonName)
}

func (proxy *Proxy) SetShouldInterceptRule(rule func(req *http.Request) bool) {
	proxy.shouldIntercept = rule
}

// SetUpstreamProxy installs a trusted programmatic choice, not a callback for
// untrusted input. It takes precedence over DialControl's direct-only policy:
// the chosen proxy resolves and dials the final destination, which DialControl
// cannot validate by checking the connection to that proxy.
func (proxy *Proxy) SetUpstreamProxy(fn func(req *http.Request) (*url.URL, error)) {
	proxy.upstreamProxy = fn
}

func (proxy *Proxy) realUpstreamProxy() func(*http.Request) (*url.URL, error) {
	return func(cReq *http.Request) (*url.URL, error) {
		req := cReq.Context().Value(proxyReqCtxKey).(*http.Request)
		return proxy.getUpstreamProxyUrl(req)
	}
}

func (proxy *Proxy) getUpstreamProxyUrl(req *http.Request) (*url.URL, error) {
	if proxy.upstreamProxy != nil {
		return proxy.upstreamProxy(req)
	}
	if proxy.Opts.DialControl != nil {
		return nil, nil
	}
	if len(proxy.Opts.Upstream) > 0 {
		return url.Parse(proxy.Opts.Upstream)
	}
	cReq := &http.Request{URL: &url.URL{Scheme: "https", Host: req.Host}}
	return http.ProxyFromEnvironment(cReq)
}

func (proxy *Proxy) getUpstreamConn(ctx context.Context, req *http.Request) (net.Conn, error) {
	proxyUrl, err := proxy.getUpstreamProxyUrl(req)
	if err != nil {
		return nil, err
	}
	var conn net.Conn
	address := helper.CanonicalAddr(req.URL)
	if proxyUrl != nil {
		conn, err = helper.GetProxyConn(ctx, proxy.dialer(), proxyUrl, address, proxy.Opts.SslInsecure)
	} else {
		conn, err = proxy.dialer().DialContext(ctx, "tcp", address)
	}
	return conn, err
}

func (proxy *Proxy) SetAuthProxy(fn func(res http.ResponseWriter, req *http.Request) (bool, error)) {
	proxy.authProxy = fn
}

// SetEntryFilter runs fn before any other handling of a request received by
// the entry, CONNECT included. When fn returns false it has written the response.
func (proxy *Proxy) SetEntryFilter(fn func(res http.ResponseWriter, req *http.Request) bool) {
	proxy.entryFilter = fn
}

// dialer opens upstream connections, applying Options.DialControl.
func (proxy *Proxy) dialer() *net.Dialer {
	return &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second, Control: proxy.Opts.DialControl}
}
