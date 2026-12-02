package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"syscall"
	"testing"

	"golang.org/x/net/http2"
)

type uploadZeros struct{}

func (uploadZeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// BenchmarkProxyUpload measures transport overhead with a generated 256 MiB
// body, without allocating or retaining the upload in either endpoint.
func BenchmarkProxyUpload(b *testing.B) {
	for _, h2 := range []bool{false, true} {
		b.Run(fmt.Sprintf("h2=%v", h2), func(b *testing.B) {
			const size int64 = 256 << 20
			s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n, err := io.Copy(io.Discard, r.Body)
				if err != nil || n != size {
					http.Error(w, "incomplete upload", 400)
					return
				}
				io.WriteString(w, "ok")
			}))
			if h2 {
				s.EnableHTTP2 = true
				s.StartTLS()
			} else {
				s.Start()
			}
			defer s.Close()
			p, err := NewProxy(&Options{CaRootPath: b.TempDir(), SslInsecure: true, StreamLargeBodies: 32 << 10, DialControl: func(string, string, syscall.RawConn) error { return nil }})
			if err != nil {
				b.Fatal(err)
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				b.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- p.Serve(ln) }()
			defer func() { p.Close(); <-done; p.attacker.client.CloseIdleConnections() }()
			var roundTrip func(*http.Request) (*http.Response, error)
			if h2 {
				c, err := net.Dial("tcp", ln.Addr().String())
				if err != nil {
					b.Fatal(err)
				}
				defer c.Close()
				fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", s.Listener.Addr(), s.Listener.Addr())
				res, err := http.ReadResponse(bufio.NewReader(c), nil)
				if err != nil || res.StatusCode != 200 {
					b.Fatalf("CONNECT: %v %v", res, err)
				}
				tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
				if err := tc.Handshake(); err != nil {
					b.Fatal(err)
				}
				tr := &http2.Transport{}
				cc, err := tr.NewClientConn(tc)
				if err != nil {
					b.Fatal(err)
				}
				defer cc.Close()
				roundTrip = cc.RoundTrip
			} else {
				u, _ := url.Parse("http://" + ln.Addr().String())
				tr := &http.Transport{Proxy: http.ProxyURL(u), DisableCompression: true}
				defer tr.CloseIdleConnections()
				roundTrip = tr.RoundTrip
			}
			b.SetBytes(size)
			b.ResetTimer()
			for range b.N {
				req, _ := http.NewRequestWithContext(context.Background(), "POST", s.URL, io.LimitReader(uploadZeros{}, size))
				req.ContentLength = size
				res, err := roundTrip(req)
				if err != nil {
					b.Fatal(err)
				}
				data, err := io.ReadAll(res.Body)
				res.Body.Close()
				if err != nil || res.StatusCode != 200 || string(data) != "ok" {
					b.Fatalf("upload: status=%d body=%q error=%v", res.StatusCode, data, err)
				}
			}
			b.StopTimer()
		})
	}
}
