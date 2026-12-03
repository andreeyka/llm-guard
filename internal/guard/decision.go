package guard

import (
	"encoding/json"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"llm-guard/internal/config"
	"log/slog"
	"net/http"
	"strings"
)

// Journal statuses of a flow.
const (
	statusPassed   = "passed"
	statusBlocked  = "blocked"
	statusDropped  = "dropped"
	statusClean    = "clean"
	statusMasked   = "masked"
	statusRedacted = "redacted"
	statusObserved = "observed"
)

// unsupported finalizes an outbound decision before the transport sends
// headers. Every flow it sees is protected: admission happened at the headers.
// block answers locally; pass forwards the original request, unprotected.
func (a *Addon) unsupported(f *proxy.Flow, reason string) {
	fl := a.flow(f)
	if fl == nil || a.refuse(fl, reason) {
		return
	}
	if grpcMedia(f.Request.Header) {
		f.Response = grpcRefusal(reason)
		return
	}
	code := http.StatusUnprocessableEntity
	if reason == "body_limit" {
		code = http.StatusRequestEntityTooLarge
	}
	f.Response = refusal(code, reason)
}

// Reasons of the proxy's own refusals.
const (
	// reasonUnregistered refuses an operation of a provider host that the
	// endpoint registry does not list.
	reasonUnregistered = "unregistered_operation"
	// reasonFileOperation refuses an upload or a batch under file_operations: block.
	reasonFileOperation = "file_operation"
	// reasonTelemetryDropped marks a telemetry request answered locally with 200 OK.
	reasonTelemetryDropped = "telemetry_dropped"
	// reasonTelemetryBlocked refuses a telemetry request under telemetry: block.
	reasonTelemetryBlocked = "telemetry_blocked"
)

// refuse applies on_unsupported to a request that cannot be masked and
// reports whether it passes: pass forwards the original, unprotected and
// journaled as passed; block refuses it.
func (a *Addon) refuse(fl *flow, reason string) bool {
	fl.reason, fl.forwarded = reason, false
	// provider_credentials: block, file_operations: block and telemetry: block
	// are decisions of their own, not requests the proxy cannot mask:
	// on_unsupported: pass does not forward them.
	policy := reason == engine.CodeProviderCredential || reason == reasonFileOperation || reason == reasonTelemetryBlocked
	if fl.bundle.Security.OnUnsupported == config.UnsupportedPass && !policy {
		fl.status, fl.partial, fl.record.Sent = statusPassed, true, journal.SentOriginal
		slog.Warn("request forwarded unmasked", "reason", reason, "on_unsupported", config.UnsupportedPass)
		return true
	}
	fl.status, fl.record.Sent = statusBlocked, journal.SentNothing
	return false
}

// fileOperation applies the file_operations policy to an upload or a batch:
// the proxy cannot read the files it carries or refers to. allow forwards it
// unmasked and journals it as passed; block refuses it.
func (a *Addon) fileOperation(f *proxy.Flow, fl *flow) {
	if fl.bundle.Security.FileOperations != config.FileOperationsAllow {
		a.unsupported(f, reasonFileOperation)
		return
	}
	fl.reason, fl.status, fl.partial, fl.record.Sent = reasonFileOperation, statusPassed, true, journal.SentOriginal
	slog.Warn("file operation forwarded unmasked", "path", f.Request.URL.Path, "file_operations", config.FileOperationsAllow)
}

// blockTelemetry refuses a telemetry endpoint under telemetry: block without
// storing request bytes. on_unsupported: pass never bypasses it.
func (a *Addon) blockTelemetry(f *proxy.Flow, fl *flow) {
	fl.original = nil
	a.unsupported(f, reasonTelemetryBlocked)
}

// dropTelemetry answers a telemetry endpoint locally with a quiet 200 OK
// (or Grpc-Status: 0 for gRPC) without forwarding anything upstream or storing
// request/response bodies in the journal.
func (a *Addon) dropTelemetry(f *proxy.Flow, fl *flow) {
	fl.status = statusDropped
	fl.reason = reasonTelemetryDropped
	fl.forwarded = false
	fl.record.Sent = journal.SentNothing
	fl.original = nil
	h := f.Request.Header
	switch {
	case grpcMedia(h):
		f.Response = &proxy.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/grpc"}},
			Body:       []byte{0, 0, 0, 0, 0},
			Trailer:    http.Header{"Grpc-Status": {"0"}},
		}
	case protoMedia(h):
		f.Response = &proxy.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/x-protobuf"}},
		}
	case jsonMedia(h):
		f.Response = &proxy.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       []byte("{}"),
		}
	default:
		f.Response = &proxy.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{},
		}
	}
}

// abort replaces a response the engine refused to deliver: nothing of it
// reaches the client.
func (a *Addon) abort(f *proxy.Flow, fl *flow, reason string) {
	fl.reason, fl.identity = reason, false
	slog.Warn("response withheld", "reason", reason)
	if grpcMedia(f.Request.Header) {
		f.Response = grpcRefusal(reason)
		return
	}
	f.Response = refusal(http.StatusBadGateway, reason)
}

func refusal(code int, reason string) *proxy.Response {
	body, _ := json.Marshal(struct {
		Reason string `json:"reason"`
	}{reason})
	return &proxy.Response{StatusCode: code, Header: http.Header{"Content-Type": {"application/json"}}, Body: body}
}

// An explicit payload digest or a SigV4 body hash cannot survive a body edit.
func signedBody(r *proxy.Request) bool {
	h := r.Header
	if h.Get("Content-MD5") != "" || h.Get("Content-Digest") != "" || h.Get("Digest") != "" {
		return true
	}
	hash := h.Get("X-Amz-Content-Sha256")
	if hash == "UNSIGNED-PAYLOAD" {
		return false
	}
	return hash != "" || strings.HasPrefix(h.Get("Authorization"), "AWS4-")
}

// websocketUpgrade reports a request to switch the connection to WebSocket.
func websocketUpgrade(h http.Header) bool {
	return headerHasToken(h, "Connection", "upgrade") && headerHasToken(h, "Upgrade", "websocket")
}

func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for part := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

// requestHasBody reports a request that declares a body: a nonzero or
// unknown length, or a transfer coding. Headers decide, before any read.
func requestHasBody(r *proxy.Request) bool {
	if raw := r.Raw(); raw != nil {
		return raw.ContentLength != 0 || len(raw.TransferEncoding) > 0
	}
	return len(r.Body) > 0 || r.Header.Get("Transfer-Encoding") != "" || r.Header.Get("Content-Length") != "" && r.Header.Get("Content-Length") != "0"
}
