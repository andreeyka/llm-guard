package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Whatever can still become an HTTP request line is HTTP, however the bytes
// arrive; only a stream that has broken that shape keeps the raw tunnel.
func TestPlainHTTP(t *testing.T) {
	for _, tc := range []struct {
		pieces []string
		http   bool
	}{
		{[]string{"GET / HTTP/1.1\r\n"}, true},
		{[]string{"P", "O", "ST /v1/responses HTTP/1.1\r\n"}, true},
		{[]string{"\r\n", "POST / HTTP/1.1\r\n"}, true},
		{[]string{"M-SEARCH * HTTP/1.1\r\n"}, true},
		{[]string{strings.Repeat("A", 5000)}, true},
		{[]string{"SSH-2.0-OpenSSH_9.6\r\n"}, false},
		{[]string{"\x00\x01binary"}, false},
		{[]string{" GET / HTTP/1.1\r\n"}, true},
		{[]string{"\tPOST / HTTP/1.1\r\n"}, true},
		{[]string{"POST\t/ HTTP/1.1\r\n"}, true},
		{[]string{"post / HTTP/1.1\r\n"}, true},
		{[]string{"PUT\v/ HTTP/1.1\r\n"}, true},
		{[]string{"PUT\f/ HTTP/1.1\r\n"}, true},
		{[]string{"PUT\r/ HTTP/1.1\r\n"}, true},
		{[]string{"PUT\r", "/ HTTP/1.1\r\n"}, true},
		{[]string{"SSH-2.0-OpenSSH_9.6\r", "\n"}, false},
	} {
		client, server := net.Pipe()
		go func() {
			for _, p := range tc.pieces {
				io.WriteString(client, p)
				time.Sleep(5 * time.Millisecond)
			}
		}()
		c := &wrapClientConn{Conn: server, r: bufio.NewReader(server)}
		got, err := plainHTTP(c)
		if err != nil || got != tc.http {
			t.Errorf("%q: http=%v err=%v", strings.Join(tc.pieces, "|"), got, err)
		}
		client.Close()
		server.Close()
	}
	// A client that leaves before the shape is decided gets no tunnel.
	client, server := net.Pipe()
	go func() { io.WriteString(client, "POS"); client.Close() }()
	if _, err := plainHTTP(&wrapClientConn{Conn: server, r: bufio.NewReader(server)}); err == nil {
		t.Error("an undecided stream was classified")
	}
}

func TestPublicRawTunnelClosed(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	read := make(chan []byte, 1)
	go func() {
		c, err := upstream.Accept()
		if err != nil {
			read <- nil
			return
		}
		defer c.Close()
		b, _ := io.ReadAll(c)
		read <- b
	}()
	p, err := NewProxy(&Options{CaRootPath: t.TempDir(), DenyRawTunnel: true})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- p.Serve(ln) }()
	defer func() { p.Close(); <-done }()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", upstream.Addr(), upstream.Addr())
	br := bufio.NewReader(c)
	r, err := http.ReadResponse(br, nil)
	if err != nil || r.StatusCode != 200 {
		t.Fatalf("CONNECT: %v %v", r, err)
	}
	if _, err := io.WriteString(c, "SSH-2.0-test\r\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("raw tunnel remained open")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("raw tunnel was not closed")
	}
	if b := <-read; len(b) != 0 {
		t.Fatalf("raw bytes reached upstream: %q", b)
	}
}

// Authorities compare without case, a final dot or an implied default port.
func TestCanonicalAuthority(t *testing.T) {
	for _, tc := range []struct{ a, b, scheme string }{
		{"API.example.com:443", "api.example.com.", "https"},
		{"api.example.com:80", "api.example.com", "http"},
		{"[::1]:443", "[::1]", "https"},
		{"127.0.0.1:8080", "127.0.0.1:8080", "http"},
	} {
		if canonicalAuthority(tc.a, tc.scheme) != canonicalAuthority(tc.b, tc.scheme) {
			t.Errorf("%s != %s", tc.a, tc.b)
		}
	}
	for _, tc := range []struct{ a, b, scheme string }{
		{"api.example.com:443", "api.example.com", "http"},
		{"api.example.com:443", "other.example.com:443", "https"},
		{"127.0.0.1:8080", "127.0.0.1", "http"},
		{"127.0.0.1:8080", "", "http"},
	} {
		if canonicalAuthority(tc.a, tc.scheme) == canonicalAuthority(tc.b, tc.scheme) {
			t.Errorf("%s == %s", tc.a, tc.b)
		}
	}
}
