This directory contains the proxy, certificate and helper packages from
go-mitmproxy v1.9.5 under the upstream MIT license. Guard uses a local module
replacement to consume one change in the response writer.

The original writer discards errors from HTTP Flush. Guard publishes a history
entry when the writer requests EOF after delivering the last data. This copy
checks short writes, propagates flush errors with http.ResponseController
and stops copying on the first delivery error. The regression test exercises
a buffered write followed by a failing flush.

Run the transport regression with
`go test github.com/lqqyt2423/go-mitmproxy/proxy -run TestCopyStopsOnFlushError`.
