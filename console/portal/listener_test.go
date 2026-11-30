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
