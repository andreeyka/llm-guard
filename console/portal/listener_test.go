package portal

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestListenerDrainCloseAndRebind(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	l, err := NewListener(ListenerConfig{Address: "127.0.0.1:0", Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-release
		_, _ = w.Write([]byte("done"))
	})})
	if err != nil {
		t.Fatal(err)
	}
	if err = l.Start(); err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	result := make(chan error, 1)
	go func() {
		resp, err := http.Get("http://" + address)
		if err == nil {
			_, err = io.ReadAll(resp.Body)
			resp.Body.Close()
		}
		result <- err
	}()
	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err = l.Quiesce(ctx); err == nil {
		t.Fatal("false drain success")
	}
	if err = l.Start(); err == nil {
		t.Fatal("rebind while active")
	}
	close(release)
	if err = <-result; err != nil {
		t.Fatal(err)
	}
	if err = l.Quiesce(context.Background()); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal("port retained", err)
	}
	ln.Close()
	if err = l.Start(); err != nil {
		t.Fatal("rebind", err)
	}
	if err = l.Close(); err != nil {
		t.Fatal(err)
	}
	if err = l.Start(); err == nil {
		t.Fatal("start after final close")
	}
}

func TestListenerTLS(t *testing.T) {
	seed := httptest.NewTLSServer(http.NotFoundHandler())
	config := seed.TLS.Clone()
	seed.Close()
	l, err := NewListener(ListenerConfig{Address: "127.0.0.1:0", TLS: config, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			t.Error("missing TLS")
		}
		w.WriteHeader(401)
	})})
	if err != nil {
		t.Fatal(err)
	}
	if err = l.Start(); err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr}
	r, err := c.Get("https://" + l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != 401 {
		t.Fatal(r.StatusCode)
	}
}

func TestListenerRejectsPlaintextPublicBind(t *testing.T) {
	for _, addr := range []string{":9081", "0.0.0.0:9081", "192.0.2.1:9081", "[::]:9081", "localhost:9081"} {
		if _, err := NewListener(ListenerConfig{Address: addr, Handler: http.NotFoundHandler()}); err == nil {
			t.Fatal(addr)
		}
	}
}
func TestListenerForceCloseReleasesPort(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	l, err := NewListener(ListenerConfig{Address: "127.0.0.1:0", Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(entered); <-release })})
	if err != nil {
		t.Fatal(err)
	}
	defer close(release)
	if err = l.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		r, e := http.Get("http://" + l.Addr().String())
		if e == nil {
			r.Body.Close()
		}
	}()
	<-entered
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if l.Quiesce(ctx) == nil {
		t.Fatal("drain did not time out")
	}
	if err = l.ForceClose(); err != nil {
		t.Fatal(err)
	}
	<-done
	ln, err := net.Listen("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
}

func TestListenerHSTSOnlyWithTLS(t *testing.T) {
	seed := httptest.NewTLSServer(http.NotFoundHandler())
	defer seed.Close()
	for _, secure := range []bool{false, true} {
		cfg := ListenerConfig{Address: "127.0.0.1:0", Handler: http.NotFoundHandler()}
		scheme := "http"
		if secure {
			cfg.TLS = seed.TLS.Clone()
			scheme = "https"
		}
		l, err := NewListener(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err = l.Start(); err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		resp, err := seed.Client().Get(scheme + "://" + l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if got := resp.Header.Get("Strict-Transport-Security") != ""; got != secure {
			t.Fatalf("TLS %v HSTS %v", secure, got)
		}
	}
}
