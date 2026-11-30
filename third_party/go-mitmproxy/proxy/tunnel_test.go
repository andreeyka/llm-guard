package proxy

import (
	"bufio"
	"io"
	"net"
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
