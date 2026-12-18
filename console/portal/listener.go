package portal

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/andreeyka/llm-guard/console"
)

// ListenerConfig configures a [Listener]. Without TLS the address must be a
// loopback IP. A Broker requires TLS; it is enabled on Start and disabled on
// Quiesce, Close and ForceClose.
type ListenerConfig struct {
	Address string
	Handler http.Handler
	// TLS must contain certificates or GetCertificate. Nil explicitly means HTTP.
	TLS    *tls.Config
	Broker *Broker
}

// Listener serializes bind/drain/rebind. A timed-out drain retains the server
// until another Quiesce succeeds; Start cannot hide still-running handlers.
type Listener struct {
	mu       sync.Mutex
	cfg      ListenerConfig
	server   *http.Server
	addr     net.Addr
	closed   bool
	serveErr error
	done     chan error
}

// NewListener validates c and returns a stopped listener. It returns
// console.ErrInvalid for a missing address or handler, a non-loopback HTTP
// address, a broker without TLS or a TLS config without certificates. With
// TLS it adds HSTS and requires at least TLS 1.2.
func NewListener(c ListenerConfig) (*Listener, error) {
	if c.Address == "" || c.Handler == nil {
		return nil, console.ErrInvalid
	}
	host, _, err := net.SplitHostPort(c.Address)
	if err != nil {
		return nil, console.ErrInvalid
	}
	if c.TLS == nil && (net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback()) {
		return nil, console.ErrInvalid
	}
	if c.Broker != nil && c.TLS == nil {
		return nil, console.ErrInvalid
	}
	if c.TLS != nil {
		inner := c.Handler
		c.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
			inner.ServeHTTP(w, r)
		})
		c.TLS = c.TLS.Clone()
		if len(c.TLS.Certificates) == 0 && c.TLS.GetCertificate == nil && c.TLS.GetConfigForClient == nil {
			return nil, console.ErrInvalid
		}
		if c.TLS.MinVersion < tls.VersionTLS12 {
			c.TLS.MinVersion = tls.VersionTLS12
		}
	}
	return &Listener{cfg: c}, nil
}

// Start binds the address and serves in the background. It returns
// console.ErrConflict when the listener is closed or already serving.
func (l *Listener) Start() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.server != nil {
		return console.ErrConflict
	}
	ln, err := net.Listen("tcp", l.cfg.Address)
	if err != nil {
		return err
	}
	l.addr = ln.Addr()
	l.serveErr = nil
	l.done = make(chan error, 1)
	if l.cfg.TLS != nil {
		ln = tls.NewListener(ln, l.cfg.TLS)
	}
	s := &http.Server{Handler: l.cfg.Handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
	l.server = s
	if l.cfg.Broker != nil {
		l.cfg.Broker.SetEnabled(true)
	}
	done := l.done
	go func() { done <- s.Serve(ln) }()
	return nil
}

// Addr returns the address bound by the last Start, or nil before it.
func (l *Listener) Addr() net.Addr { l.mu.Lock(); defer l.mu.Unlock(); return l.addr }

// Quiesce stops accepts immediately and drains admitted requests. Its error
// must block plugin replacement. The caller can retry after a deadline.
func (l *Listener) Quiesce(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cfg.Broker != nil {
		l.cfg.Broker.SetEnabled(false)
	}
	if l.server == nil {
		return l.serveErr
	}
	if err := l.server.Shutdown(ctx); err != nil {
		return err
	}
	if err := <-l.done; !errors.Is(err, http.ErrServerClosed) {
		l.serveErr = err
	}
	l.server = nil
	return l.serveErr
}

// Close is terminal and drains without a deadline. Hosts with bounded cleanup
// use Quiesce(ctx) first and MUST NOT unload shared services after its failure.
func (l *Listener) Close() error {
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
	return l.Quiesce(context.Background())
}

// ForceClose terminates network connections after a replacement drain deadline.
// Admitted host operations must retain their service references until return.
func (l *Listener) ForceClose() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	if l.cfg.Broker != nil {
		l.cfg.Broker.SetEnabled(false)
	}
	if l.server == nil {
		return nil
	}
	err := l.server.Close()
	<-l.done
	l.server = nil
	return err
}
