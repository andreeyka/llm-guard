package proxy

import (
	"errors"
	"net"
	"testing"
)

// The close a relay or the handler decided ends the session whichever
// direction reports first: the other direction only sees its connection
// closed under it.
func TestSessionErrorPrefersDecidedClose(t *testing.T) {
	decided := &WebSocketClose{Code: 1009, Reason: "message_too_big", Client: true}
	broken := errors.New("use of closed network connection")
	for _, tc := range []struct {
		first, second, want error
	}{
		{decided, broken, decided},
		{broken, decided, decided},
		{broken, nil, broken},
		{nil, broken, broken},
		{nil, nil, nil},
	} {
		if got := sessionError(tc.first, tc.second); got != tc.want {
			t.Errorf("sessionError(%v, %v) = %v, want %v", tc.first, tc.second, got, tc.want)
		}
	}
}

// Closing the proxy stops the attacker's server: its listener refuses
// Accept, so no goroutine keeps the proxy and its addons alive.
func TestCloseStopsAttacker(t *testing.T) {
	p, err := NewProxy(&Options{CaRootPath: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- p.Serve(ln) }()
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	<-served
	if _, err := p.attacker.listener.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("attacker still accepts: %v", err)
	}
	p.attacker.listener.accept(new(nopConn)) // a late connection is closed, not blocked on
}

type nopConn struct{ net.Conn }

func (nopConn) Close() error { return nil }
