package proxy

import (
	"net/http"
	"strings"
)

// WebSocketRelayer is an optional Addon interface. It is asked once for every
// WebSocket upgrade that passed Requestheaders, before the upstream handshake.
// An addon that returns a relay takes over the data messages of the session:
// from then on the handler forwards nothing by itself, in either direction.
type WebSocketRelayer interface {
	WebSocketRelay(*Flow) WebSocketRelay
}

// WebSocketRelay carries the data messages of one WebSocket session. The
// handler reads complete messages, fragments joined, and calls Client and
// Server sequentially per direction; the two directions run concurrently.
// Control frames are answered by the handler and never reach the relay.
type WebSocketRelay interface {
	// MaxMessageBytes bounds one message in either direction; a larger
	// message closes the session (1009) before any of it is relayed.
	MaxMessageBytes() int64
	// Client handles one message from the client; send writes to the server.
	Client(kind int, data []byte, send WebSocketSend) error
	// Server handles one message from the server; send writes to the client.
	Server(kind int, data []byte, send WebSocketSend) error
	// End is called once, after both directions have stopped, with the error
	// that ended the session: nil for a normal close, a *WebSocketClose
	// returned by the relay, or the transport error.
	End(err error)
}

// WebSocketSend writes one complete message to the other side of a relay.
type WebSocketSend func(kind int, data []byte) error

// WebSocketClose is the error a relay returns to end the session: the client
// receives a close frame with Code and Reason, the server a normal close, and
// the message that caused it is not forwarded.
type WebSocketClose struct {
	Code   int
	Reason string
	// Client is set by the handler when a client message caused the close,
	// such as one over MaxMessageBytes; End reports it to the relay.
	Client bool
}

func (e *WebSocketClose) Error() string { return "websocket closed by relay: " + e.Reason }

// isWebSocketUpgrade reports a request to switch to WebSocket. Connection and
// Upgrade are token lists compared without case, in any of their header lines,
// so every spelling an HTTP server accepts reaches the WebSocket handler.
func isWebSocketUpgrade(req *http.Request) bool {
	return headerToken(req.Header, "Connection", "upgrade") && headerToken(req.Header, "Upgrade", "websocket")
}

func headerToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for part := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}
