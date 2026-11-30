package guard

import (
	"encoding/json"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"llm-guard/internal/config"
	"log/slog"
	"net/http"
	"strings"
)

// unsupported finalizes an outbound decision before the transport sends
// headers. Every flow it sees is protected: admission happened at the headers.
func (a *Addon) unsupported(f *proxy.Flow, reason string) {
	x := a.flow(f)
	if x == nil {
		return
	}
	if x.turn.budget != nil {
		if d := x.turn.budget.Failure(); d.Counter != "" {
			slog.Info("masking work limit reached", "counter", d.Counter, "used", d.Used, "requested", d.Requested, "limit", d.Limit)
		}
	}
	x.reason = reason
	x.admitted = false
	if a.cfg.Unsupported == config.UnsupportedPass {
		x.status = "passed"
		slog.Warn("request forwarded unmasked", "reason", reason, "on_unsupported", config.UnsupportedPass)
		return
	}
	x.status = "blocked"
	code := http.StatusUnprocessableEntity
	if reason == "body_limit" {
		code = http.StatusRequestEntityTooLarge
	}
	body, _ := json.Marshal(struct {
		Reason string `json:"reason"`
	}{reason})
	f.Response = &proxy.Response{StatusCode: code, Header: http.Header{"Content-Type": {"application/json"}}, Body: body}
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
