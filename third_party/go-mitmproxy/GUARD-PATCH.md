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
