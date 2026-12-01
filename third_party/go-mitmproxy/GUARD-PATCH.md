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
The upstream in-memory SSE event list and its DisableSSERecording switch were
removed in PX-6; streamed transport is unchanged. The upstream web client is not included: the journal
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

## PX-3: WebSocket session target, failures, panic recovery and streaming

SEC-PROXY-07: `handleWSS` copies the URL seen by addons, maps HTTP(S) to
WS(S), removes userinfo and derives both the dial request and canonical server
address from that copy. It does not replace the incoming request URL. The dead
`handle` path and its connection response writer are removed.

REL-PROXY-09: each message pump recovers panics, logs the stack and returns a
1011 `internal_error` close to the client and relay. Both pumps finish before
`End`, which is now deferred so handler panics also release relay resources.
Handler panics report a 1011 `internal_error` to `End` before being rethrown
for `net/http` to recover; they must not be journaled as normal cancellation.
`TestWebSocketHandlerPanicReportsFailure` covers start and end addon panics.

REL-PROXY-10: upstream handshakes use the request context, a shared 30-second timeout
and TLS 1.2 minimum. The deadline covers `getUpstreamConn` as well as the
WebSocket handshake, including HTTP CONNECT, HTTPS and SOCKS5 upstream
proxies. Tests cover silent proxies of all three types and wait for the flow
to finish and the upstream connection to close. Before client upgrade, refusal yields 502
`upstream_refused_upgrade`, timeout yields 504 `upstream_timeout`, and other
connection failures yield 502 `upstream_unavailable`. Responses are JSON with
`Connection: close`; upstream response bodies and headers are not forwarded.
Gorilla still owns closing failed handshake connections. An approved addition
to the brief sets `closeAfterResponse` before dialing: the upstream wrapper
must not close a TLS client before its error response is written. A successful
upgrade leaves HTTP keep-alive and its WebSocket connection owns closure.
Client upgrade validation also sets `Connection: close` before Gorilla runs:
a rejected upgrade must deliver its 400/405 and close the TLS tunnel, rather
than reuse a WebSocket-only server connection for a subsequent HTTP request.
`TestWebSocketRejectedUpgradeClosesTLSTunnel` covers missing keys and non-GET
methods followed by another request on the same TLS connection.

DOS-MITM-19 (WebSocket): sessions without a relay copy messages with
`NextReader`, `NextWriter` and `io.Copy`, retaining only transport buffers.
`WebSocketMessage` (type and addon hook) and `WebSocketData.Messages` are
removed; `WebSocketData` remains a session marker, and start/end hooks remain.
Relayed sessions still read whole messages under the relay's read limit.

Regression tests in `proxy/websocket_test.go` cover both relay panic directions
and a subsequent healthy session, unavailable and refusing upstreams, handshake
timeout, a rewritten flow target, and TLS-tunnel refusal. Streaming tests echo
200 messages of 256 KiB, hash a 64 MiB message, and verify that a partial message
arrives before its sender closes the message writer.

Validation: `go test -race github.com/lqqyt2423/go-mitmproxy/proxy -run
'TestWebSocket|TestSession|TestCloseStopsAttacker' -count=1` and
`go test -race ./internal/guard -run TestWebSocket -count=1` from the root module.

Additional review coverage exercises absolute-form `ws://` and `wss://`
request targets through the entry listener, both successful upgrades and
sanitized upstream refusals. Timeout tests observe `Flow.Done` to verify that
the handler finishes instead of relying on process-wide goroutine counts.

## PX-2: Preserve destination egress policy

`NewProxy` rejects `Upstream` combined with `DialControl`: an upstream proxy
resolves and dials the destination itself. With `DialControl`,
`getUpstreamProxyUrl` skips environment proxy discovery. Explicit
`SetUpstreamProxy` callbacks retain precedence as a trusted programmatic
choice; local mode retains environment proxy support.

`GetProxyConn` now takes the caller's `*net.Dialer` for HTTP(S) connections
and the SOCKS5 forward dialer, preserving connection timeouts. The proxy
passes its configured dialer; controlling a proxy socket alone does not
validate the final destination behind that proxy.

Regression tests in `proxy/upstream_test.go` verify environment isolation
(with a subprocess because Go caches environment proxy settings), direct
dial control, constructor rejection, and use of the configured dialer for
a local HTTP CONNECT proxy.

## PX-2 review: mutable options and upstream dialer coverage

`getUpstreamProxyUrl` checks `DialControl` before `Opts.Upstream`, so changing
options after construction cannot enable an upstream that bypasses final
destination checks. `SetUpstreamProxy` godoc identifies its trusted override
semantics and warns against untrusted input.

Tests cover mutated options and preserved trusted callback precedence,
HTTP/HTTPS CONNECT success, and HTTP/HTTPS/SOCKS5 dialer Control refusal.
The environment subprocess must report the exact target test passing; an
empty test selection can no longer silently succeed. All network tests use
loopback listeners with bounded dial operations.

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

## PX-4: Intercepted TLS and proxy keep-alive

SEC-PROXY-06: attack selects the shared controlled transport when the request
address differs from the connection's pinned upstream. It keeps the first
upstream alive for subsequent requests to that address. The plain pinned
transport also refuses DialContext calls for another address.

SEC-PROXY-08: connectTLSName now returns an error for mismatched SNI and uses
the CONNECT hostname for both certificate issuance and upstream verification.
Case and a final dot are insignificant; absent SNI still supports IP literals.
This supersedes the earlier SNI preference described above: SNI must now match
CONNECT, including when CONNECT names an IP. Both eager and lazy interception
reject mismatches before an upstream TLS handshake. Both downstream configs
require TLS 1.2. Upstream ignores versions below TLS 1.2 and GREASE, defaults
to TLS 1.2 or newer when no usable versions remain, and uses Go's cipher suites
instead of copying ClientHello cipher suites.

wrapServerConn.Close no longer closes or half-closes the client connection:
the transport can close upstream before the handler delivers its buffered
response. HTTP response framing and the HTTP server own downstream closure;
raw transfer paths retain their explicit connection cleanup. This also avoids
premature full socket closure on a TLS entry with Connection: close.

When an idle pinned upstream closes, attack reads its closed flag under
closeMu and selects the shared transport for the next request. That transport
retains DialControl/egress checks. requestTarget still canonicalizes the target
and enforces the tunnel authority before dispatch, so a replacement TLS
connection uses the same CONNECT hostname for SNI and certificate verification.
TestProxyKeepAliveAfterPinnedUpstreamCloses covers plain and intercepted TLS,
successful and denied redials, mismatched authority refusal, and unchanged SNI.

Regression coverage: TestPlainProxyKeepAliveDeliversToEachHost (A/B/A on one
socket), TestPlainProxyPinnedDialRejectsDifferentAddress, TestConnectTLSName,
TestTunnelSNIMustMatchAuthority (both certificate modes, no upstream
ClientHello), TestUpstreamTLSAtLeast12, TestUpstreamTLSUsesIndependentCipherSuites,
TestTLSEntryConnectionCloseDeliversFullResponse. The console separately rejects non-ASCII registry
hosts with a punycode hint, without adding a dependency to the fork.

PX-4 review follow-up: normalizedAuthority rejects non-ASCII bytes before
normalization, returning 400 invalid_authority from requestTarget. Requests
and registry entries must use ASCII/punycode names. TestRequestTargetAuthorities
covers both authority fields, and TestTargetAuthorityCatalogAgreement checks
punycode acceptance and Unicode refusal by the HTTP parser and registry.

The obsolete closeAfterResponse field and its HTTP/WebSocket assignments were
removed after review: wrapServerConn.Close no longer reads it. This supersedes
the PX-3 flag workaround; HTTP response framing and WebSocket ownership still
control downstream closure.

## PX-5: connection timeouts, stream failures, and HTTP/2 shutdown

- Default ReadHeaderTimeout to 30 seconds, IdleTimeout to two minutes, and
  HandshakeTimeout to 30 seconds. Apply header/idle limits to both HTTP servers.
  Bound post-CONNECT protocol detection and both TLS handshakes; clear the read
  deadline before handing the connection to HTTP or raw transfer. The common
  serverTlsHandshake applies the timeout to lazy upstream TLS too, retaining
  the parent request context so client cancellation still stops the handshake.
- Abort a response on stream read/write/flush errors with http.ErrAbortHandler.
  Preserve that sentinel through the addon panic recovery so net/http closes
  HTTP/1.1 or resets the H2 stream; FlowFinished still runs with incomplete delivery.
- Track manually served TLS H2 connections and reject admission during shutdown.
  ConfigureServer registers the existing manual ServeConn path for graceful
  GOAWAY; it does not move these wrapped connections through TLSNextProto.
  Wait for ServeConn completion; close remaining H2 connections on context expiry
  or Close. A first ConnState callback rejects startup racing with shutdown.
- Regression coverage in proxy/timeouts_test.go includes partial CONNECT/TLS,
  idle entry/tunnel clients, slow headers, active streams outliving idle deadlines,
  broken response readers, H2 close/idle shutdown/drain/deadline and single service.

## PX-5 review: timeout defaults

Normalize nonpositive ReadHeaderTimeout, IdleTimeout and HandshakeTimeout to
public defaults in NewProxy. Negative durations no longer immediately expire
CONNECT handshakes. TestNegativeTimeoutDefaults covers the three options.

## PX-5 review: request body idle reads and HTTP/2 regressions

Bound each request-body read with IdleTimeout through ResponseController, for
buffered and streaming forwarding alike. Clear the deadline after successful
reads so processing and response delivery are not timed as body inactivity;
retain expired deadlines on errors and bound net/http's unread-tail cleanup.
The wrapper is local to proxy reads, leaving net/http's original Body intact.
Serialize deadline calls with handler teardown so a late transport read cannot
access a recycled response writer. HTTP/2 deadlines apply to one stream.

TestRequestBodyIdleTimeout covers absent/partial bodies and progressing uploads
past the timeout, with buffered and streamed forwarding and a slow response.
TestHTTP2RequestBodyIdleTimeout verifies stream isolation. TestHTTP2IdleTimeout
covers connections before and after a request, allowing the GOAWAY grace period;
TestHTTP2ReplyAbortsOnlyStream checks INTERNAL_ERROR/RST_STREAM, incomplete
FlowFinished, and a successful connection Ping afterward.

## PX-5 re-review: bound unread bodies on early refusals

Arm a body read deadline at the beginning of entry.ServeHTTP and
attacker.ServeHTTP, before authentication, requestTarget and addon callbacks.
This bounds net/http's synchronous unread-body drain both while writing an
early response and when closing a refused request. Existing idleBodyReader
then manages deadlines on the normal reading path.

TestProxyFilterClosesStalledBody exercises real ProxyFilter 407 responses for
POST/CONNECT and body sizes 0, 1000 and 300000. TestEarlyRefusalClosesStalledBody
covers Requestheaders refusal and 421 inside CONNECT with an incomplete body.

## PX-5 re-review: coalesce request body deadline updates

Keep the deadline between partial body reads and clear it only when the body
finishes. Refresh at most once per IdleTimeout/4 window. If progress arrives
within the window, one deferred refresh uses the latest successful read time;
this avoids both premature expiry and additional timeout grace. Cancel pending
refreshes on completion and handler teardown, under the existing mutex, so no
callback uses a recycled response writer.

TestBodyDeadlineUpdatesAreCoalesced checks that 100 immediate one-byte reads
need only arming and final clearing. TestRequestBodyIdleTimeout/near-limit
covers progress within the batching window followed by a pause near the limit.
BenchmarkProxyUpload streams a generated 256 MiB body through h1 and h2 for
repeatable before/after transport measurements, without a 256 MiB allocation.

## PX-5 third review: clear CONNECT body deadlines after Hijack

Explicitly clear the read deadline immediately after a successful CONNECT
Hijack, before writing the established response or handing off the tunnel.
Early refusals retain their body deadline; intercepted CONNECT still installs
its separate handshake deadline afterward. WebSocket Upgrade already clears
all deadlines in gorilla/websocket, so that path needs no duplicate reset.

TestHijackedConnectClearsBodyDeadline and TestHijackedWebSocketClearsBodyDeadline
keep admitted sessions with Content-Length alive beyond IdleTimeout (WebSocket
both at entry and inside CONNECT). TestHijackedConnectClearsRetainedDeadline
uses a conforming Hijacker that retains its deadline: current Go net/http
clears deadlines internally, but the Hijacker API does not guarantee that.

## PX-5 extended CONNECT test fixture

`TestExtendedConnectRefused` now uses the attacker initialized by `NewProxy`
with default options and a temporary CA directory. This matches the production
handler's required proxy configuration, including request-body idle deadlines,
in both the parent test and its `GODEBUG=http2xconnect=1` subprocess.

## PX-8: CA persistence and certificate renewal

SEC-MITM-18: root and leaf serials use positive random 128-bit integers.
New CA directories are owner-only (0700); the private key is written through
an owner-only temporary file, synced, closed and atomically renamed (0600).
Public certificate files use the same atomic path with mode 0644. Existing CA
files still load without changing permissions. Leaves include their parsed
certificate, never outlive the root, and are replaced in the cache within
24 hours of expiry. This does not rotate an expiring root CA.

Tests cover file permissions under umask 022, 200 concurrent leaf serials,
root serials, cached leaf renewal and retention, and the root expiry bound.

## PX-8 review follow-up: durable rename and root-bound leaf caching

After atomically renaming a CA file, sync its directory so the new name is
persisted too; propagate directory open/sync errors. A still-valid cached leaf
whose expiry already reaches the root's expiry is reused even within the
24-hour renewal margin, since signing again cannot extend its lifetime.
Compare at X.509's second precision; expired cached leaves are not reused.
`TestGetCertCachesLeafUntilRootExpiry` covers these cache boundaries.

## PX-6: remove unused traffic recorders and restrict TLS key logs

For DOS-MITM-19 items 1–2, remove the SSE recorder, its Flow data and Addon
hooks, and the unbounded body-decoding helpers. Event-stream responses still
set Flow.Stream and pass through StreamResponseModifier without recording.
The previously documented DisableSSERecording option is removed with the
recorder. Remove InstanceLogger, InstanceLogAddon and Options.LogFilePath;
llm-guard does not use their file logging (LOW-PROXY-21 item 3).

Create new SSLKEYLOGFILE files with mode 0600; existing files keep their modes.
TestKeyLogFileOwnerOnly uses a subprocess to isolate sync.Once and umask 022,
and verifies the resulting file mode (0644 before this fix, 0600 afterward).
Run all fork packages, internal/guard and cmd/llm-guard to check integration.
The root and acceptance proxy constructors no longer set DisableSSERecording;
console and plugins/cliproxy have no callers of the removed API.

Offline go mod tidy cannot resolve the fork's golang.org/x/net v0.61.0 from
the shared cache, so go.mod and go.sum are retained as permitted by the brief.
The now-unused brotli and zstd dependencies can be pruned when that version is
available. See the PX-6 section in the root MIGRATION.md for API migration.

## Audit review follow-up: WebSocket upstream cleanup and pinned transport isolation

R-H4 (WebSocket upstream socket/FD leak): `handleWSS` now closes any prior
`connCtx.ServerConn.Conn` (such as an eagerly-dialed `UpstreamCert: true`
CONNECT socket) before overwriting `connCtx.ServerConn`, keeping
`ServerDisconnected` paired with the previous `ServerConn`. It also guards
ownership of the newly dialed `serverConn.Conn` with a one-shot `NetDialContext`
and ensures `serverConn.Conn` is closed (via idempotent `wrapServerConn.Close`)
if `dialer.DialContext` fails before or after invoking `NetDialContext`, or if
`upgrader.Upgrade` fails. Regression tests:
`TestWebSocketEagerConnectClosesFirstUpstream` and
`TestWebSocketDialFailureClosesUpstreamConn` in `proxy/websocket_test.go`.

R-H5 (Pinned `net.Conn` scheme isolation, one-shot dial guards, and absolute-form
HTTPS TLS config): `ServerConn` now records its pinned `scheme`, and `attack()`
routes to `a.client` (`useSeparateClient = true`) whenever the request's scheme
differs from the pinned `ServerConn.scheme` (e.g. `GET http://host:port/a`
followed by `GET https://host:port/b` on one keep-alive proxy socket). Every
pinned `DialContext` / `DialTLSContext` closure (`attacker.serveConn` HTTP/2,
`attacker.initHttpDialFn`, `attacker.serverTlsHandshake`, and
`entry.serveTunnel`) enforces a one-shot `atomic.Bool` guard returning
`errPinnedTransport` on any second dial attempt so one `net.Conn` can never be
handed to two transport loops concurrently. `initHttpDialFn` now sets
`TLSClientConfig` with `MinVersion: tls.VersionTLS12`,
`InsecureSkipVerify: proxy.Opts.SslInsecure`, and `KeyLogWriter` matching
`attacker.client`. Regression tests:
`TestPlainProxyKeepAliveSchemeSwitchDoesNotReusePinnedSocket`,
`TestPinnedTransportsRefuseSecondDial`, and
`TestAbsoluteHTTPSHonorsSslInsecure` in `proxy/attacker_test.go`.
