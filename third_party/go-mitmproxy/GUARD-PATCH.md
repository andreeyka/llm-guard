This directory contains the proxy, certificate and helper packages from
go-mitmproxy v1.9.5 under the upstream MIT license. Guard uses a local module
replacement to observe delivery, enforce request policy, and serve the journal viewer.

The original writer discards errors from HTTP Flush. Guard publishes a history
entry when the writer requests EOF after delivering the last data. This copy
checks short writes, propagates flush errors with http.ResponseController
and stops copying on the first delivery error. The regression test exercises
a buffered write followed by a failing flush.

Run the transport regression with
`go test github.com/lqqyt2423/go-mitmproxy/proxy -run TestCopyStopsOnFlushError`.

The request path also honors a local addon response after each streaming
request modifier, before constructing or sending an upstream HTTP request.
It preserves the client's chunked framing and the length of a fixed-length
body when streaming a buffered prefix and the remaining input. The guard
integration test TestUnsupportedNeverReachesUpstream checks delivery counts,
encoded bytes, framing and the local error for both request policies.


The optional FlowFinished callback reports bytes accepted by the downstream
writer and delivery completion before the flow is released. The journal uses
this boundary when a stream breaks between two fragments of a placeholder.
DisableSSERecording bypasses the upstream in-memory event list while keeping
streamed transport. The upstream web client is not included: the journal
viewer lives in internal/inspector/web.

When ClientHello omits SNI, the proxy uses the CONNECT hostname for its
downstream certificate and for upstream TLS verification. This covers clients
connecting to an IP literal, which carries no SNI in a standard Go TLS client.

For public deployment the entry can serve TLS (an HTTPS proxy). Options.TLSConfig
wraps the entry listener; Hijack then yields the TLS connection, so interception
inside a tunnel runs TLS in TLS. Failed handshakes are logged, since they happen
inside the first read where net/http would drop the error. ReadHeaderTimeout
bounds the handshake and the CONNECT header. The client half-close no longer
asserts *net.TCPConn: a TLS client is closed instead of panicking the process.
SetEntryFilter runs ahead of every entry request, CONNECT included, and writes
its own refusal (guard uses it for the proxy key, CONNECT-only and port policy).
Options.DialControl vets each upstream connection after name resolution, both in
getUpstreamConn and in the attacker's shared client.
Regression: `go test ./cmd/llm-guard -run TestPublicMode` in the guard module.

A plain WebSocket handshake inside a CONNECT tunnel is offered to the addons'
Requestheaders before the tunnel handler upgrades it, as attacker.ServeHTTP
does for absolute-form and TLS upgrades. An addon response is written to the
client and closes the tunnel; the guard uses this to refuse WebSocket
sessions to registered AI endpoints on every transport path. The guard test
TestWebSocketTransport covers ws and wss through CONNECT.
