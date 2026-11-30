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

Plain (non-TLS) traffic inside a CONNECT tunnel is classified by plainHTTP
(proxy/tunnel.go) instead of helper.GetTunnelType. Upstream parsed only the
first buffered read (at most 4096 bytes): a request header that was larger
or arrived in two writes failed to parse, was classed as "other" and copied
by the raw transfer, past every addon. plainHTTP reads ahead until the bytes
leave the shape of an HTTP request line (optional empty lines, a method
token, a space), so the client's write boundaries and the header size no
longer matter, and a stream that may still be HTTP counts as HTTP. As RFC
9112 allows a lenient server, leading whitespace and SP, HTAB, VT, FF or a
bare CR after the method are accepted; only a stream whose first significant
byte is not a token byte, or whose first token ends the line (an SSH banner),
is not HTTP. Such a
tunnel is served by the attacker's HTTP server, which reads headers of any
length (up to MaxHeaderBytes) and routes WebSocket upgrades through
ServeHTTP and the addons' Requestheaders. Only a stream that cannot be HTTP,
such as SSH, keeps the raw transfer. Sending every non-TLS tunnel to the HTTP
server was rejected: interception applies to all hosts outside the bypass
list, and it would break other protocols tunneled through the proxy.
handleWSS dials ws:// for a plain tunnel instead of always wss://. The guard
tests TestTunnelHeaderNeverBypassesGuard, TestTunnelKeepsOtherProtocols and
TestWebSocketTransport cover large and split headers, WebSocket upgrades and
raw tunnels through CONNECT; TestPlainHTTP covers the classification.

Every request inside a CONNECT tunnel is delivered to the CONNECT target,
while addons judge it by its Host. ConnContext.Authority keeps the CONNECT
authority, and attacker.ServeHTTP answers 421 Misdirected Request, before any
addon or upstream write, when the Host header or an absolute request URL names
another authority (compared without case, a final dot or the scheme's default
port). The guard test TestTunnelHostMustMatchAuthority checks that the
provider reads no byte; TestCanonicalAuthority covers the comparison.

Proxy.Serve(ln) starts the proxy on a listener the caller already opened.
Tests use it instead of choosing a free port, closing it and listening again,
which another process could take in between.

WebSocket sessions can be relayed by an addon (S16). Every upgrade, inside a
tunnel or sent to the proxy in absolute form, goes through
webSocketHandler.serve (isWebSocketUpgrade compares the Connection and Upgrade
token lists without case, across header lines): addons judge the handshake in
Requestheaders and may answer it; then an addon implementing the optional
WebSocketRelayer interface (proxy/websocket_relay.go) may return a
WebSocketRelay that takes over every data message of the session in both
directions. The handler reads whole messages (fragments joined), bounds them
with MaxMessageBytes (1009 message_too_big), answers control frames itself and
calls Client/Server sequentially per direction. A relay ends the session by
returning *WebSocketClose: the client gets that close status, the server a
normal close, and the message is not forwarded. End reports the error that
closed the session. Compression is negotiated on neither side
(Sec-WebSocket-Extensions is not forwarded, the upgrader refuses it), so a
compressed frame is a protocol error rather than an unread message.
forwardMessages now closes both connections when the first direction stops and
waits for the other one. Without a relay the upstream WebSocketMessage
callbacks run as before. Guard tests: TestWebSocketResponsesMasked,
TestWebSocketRefusesUnknownMessages, TestWebSocketFramesAndCompression,
TestWebSocketAbsoluteFormRelayed.

S16 review: a close the handler makes for a message over MaxMessageBytes is a
*WebSocketClose with Client set when the client sent it, so the relay's End
can journal it (gorilla itself sends the 1009 frame, without reason text).
attacker.ServeHTTP refuses an HTTP/2 extended CONNECT (RFC 8441, a CONNECT
with :protocol) with 501 {"reason":"extended_connect_unsupported"} before any
addon or upstream write: the WebSocket handler serves HTTP/1.1 upgrades only.
x/net's h2 server advertises extended CONNECT only under
GODEBUG=http2xconnect=1 and resets such a stream otherwise; the proxy test
TestExtendedConnectRefused checks both, the second in a child process.

A session ends with the error the relay or the handler decided. forwardMessages
waits for both directions and returns a *WebSocketClose from either one
(sessionError): the direction that returns it closes the other connection
first, so the other direction could report its broken read earlier, and the
relay's End used to miss the 1009 close of an oversized client message, which
then went unjournaled. Test: TestSessionErrorPrefersDecidedClose; the guard
test TestWebSocketOversizedMessageJournaled waits for the journal event.

Proxy.Close and Shutdown also stop the attacker's HTTP server. Upstream, its
attackerListener never returned from Accept, so the attacker goroutine kept
every closed proxy, its addons and their compiled rules alive: a test process
grew by hundreds of megabytes per proxy-backed test until it was killed. The
listener now closes (Accept returns net.ErrClosed, a late connection is closed
rather than blocking). Test: TestCloseStopsAttacker.

## PX-1: Request targets and tunnel transport

`requestTarget` validates the target before HTTP and WebSocket addons at both
entry points. It maps upgrade-only `ws`/`wss` to `http`/`https`, refuses other
schemes with 400, and refuses a scheme or authority inconsistent with CONNECT
with 421. Addons judge the normalized target that will be delivered.

Pinned plain CONNECT transports explicitly refuse TLS dialing, and pinned TLS transports
refuse plain dialing, so a mismatched request cannot fall back to a fresh dial
outside `DialControl`. `IsTls` accepts every TLS record minor version and
SSLv2-compatible ClientHello framing, safely handles short slices, and leaves
unsupported handshakes to the TLS parser. The unused `GetTunnelType` API and
its constants were removed.

`Options.DenyRawTunnel` closes non-HTTP/non-TLS streams instead of copying them;
llm-guard enables it in public mode. The default remains false, and explicit
interception bypasses retain their direct tunnel. An eager upstream certificate
handshake may precede a refusal, but no refused HTTP request is forwarded.

Regression coverage: `TestRequestTargetSchemes`,
`TestPinnedTransportRefusesSecondDial`, `TestIsTlsRecordVersions`, and
`TestPublicRawTunnelClosed`. Root guard tests verify absolute WebSocket targets
and changed TLS record framing in lazy and eager certificate modes, including
the MITM certificate, addon refusal, and absence of upstream HTTP requests.

PX-1 review follow-up: requestTarget rejects noncanonical, empty, and
out-of-range explicit ports with 400 invalid_authority, for both Host and
URL.Host. The endpoint catalog also compares numeric ports defensively.
TestRequestTargetAuthorities and TestTargetNoncanonicalPort cover authority
variants and leading-zero CONNECT/absolute-form targets on loopback providers.

Absolute-form HTTPS outside CONNECT remains supported: initHttpDialFn lets
http.Transport start TLS over the existing cw returned by DialContext.
That socket was opened through getUpstreamConn and DialControl; no second
socket is opened for TLS. TestAbsoluteHTTPSDialControl checks masking, early
addon refusal, one controlled socket on success, and zero sockets when the
control refuses, with both plain and public TLS entry settings.

The record-version regression requires a successful MITM handshake in both
certificate modes, rather than treating a handshake error as success.
TestTargetFailedConnectClosesConnection verifies that a failed CONNECT closes
the entry connection: a subsequent keep-alive request cannot inherit its authority.

IP authority review follow-up (without a fork-to-console dependency): the
fork accepts only canonical dotted-quad IPv4 and RFC 5952 IPv6 literals.
IPv4-mapped IPv6 and inet_aton-style numeric aliases are refused with 400
invalid_authority. DNS case and a final dot are normalized before addons.
The catalog independently normalizes valid IP literals with netip.Unmap,
for both registry match keys and request hosts, and rejects ambiguous numeric
hostnames in registry configuration. It retains the original entry URL as
configuration provenance. TestTargetAuthorityCatalogAgreement exercises both
modules with one table through absolute-form and CONNECT entry paths,
verifies the canonical target and registry match, and requires zero upstream
requests and dial attempts for refused forms. The fork remains independent.
