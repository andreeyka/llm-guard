package proxy

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/lqqyt2423/go-mitmproxy/internal/helper"
	log "github.com/sirupsen/logrus"
)

var wsHandshakeTimeout = 30 * time.Second

var wsHandshakeHeaders = map[string]struct{}{
	"Upgrade":                  {},
	"Connection":               {},
	"Sec-Websocket-Key":        {},
	"Sec-Websocket-Version":    {},
	"Sec-Websocket-Extensions": {},
	"Sec-Websocket-Protocol":   {},
}

func cloneHeaderWithoutWSHandshake(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for k, vals := range h {
		if _, skip := wsHandshakeHeaders[http.CanonicalHeaderKey(k)]; skip {
			continue
		}
		if strings.EqualFold(k, "Host") {
			continue
		}
		cloned := make([]string, len(vals))
		copy(cloned, vals)
		out[k] = cloned
	}
	return out
}

type webSocketHandler struct {
	proxy *Proxy
}

func newWebSocketHandler(proxy *Proxy) *webSocketHandler {
	return &webSocketHandler{proxy: proxy}
}

// forwardMessages 双向转发 WebSocket 消息. With a relay, every data message
// goes through it instead. It returns once both directions have stopped,
// with the error that ended the session.
func (h *webSocketHandler) forwardMessages(clientWS, serverWS *websocket.Conn, f *Flow, relay WebSocketRelay) error {
	defer func() {
		for _, addon := range h.proxy.Addons {
			addon.WebSocketEnd(f)
		}
	}()
	if relay != nil {
		limit := relay.MaxMessageBytes()
		clientWS.SetReadLimit(limit)
		serverWS.SetReadLimit(limit)
	}

	errChan := make(chan error, 2)
	go func() { errChan <- h.pump(clientWS, serverWS, clientWS, true, f, relay) }()
	go func() { errChan <- h.pump(serverWS, clientWS, clientWS, false, f, relay) }()

	// The first direction to stop ends the session; closing both connections
	// stops the other one, even inside a blocked write.
	first := <-errChan
	clientWS.Close()
	serverWS.Close()
	return sessionError(first, <-errChan)
}

// sessionError is the error that ended a session, from the errors of its two
// directions. A close the relay or the handler decided (*WebSocketClose)
// wins: the direction that returns it closes the other connection before it
// returns, so the other direction may report its broken read first.
// Otherwise the first error stands, nil for a normal close of both.
func sessionError(first, second error) error {
	var closed *WebSocketClose
	switch {
	case errors.As(first, &closed):
		return first
	case errors.As(second, &closed):
		return second
	case first != nil:
		return first
	}
	return second
}

// pump copies the messages of one direction. On return it closes the
// destination with a normal close frame; a relay refusal or an oversized
// message first sends its own close status to the client.
func (h *webSocketHandler) pump(from, to, client *websocket.Conn, fromClient bool, f *Flow, relay WebSocketRelay) (err error) {
	defer func() {
		var refusal *WebSocketClose
		if errors.As(err, &refusal) {
			_ = client.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(refusal.Code, refusal.Reason), time.Now().Add(time.Second))
		}
		if refusal == nil || to != client {
			_ = to.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
		}
		to.Close()
	}()
	defer func() {
		if r := recover(); r != nil {
			log.Errorf("websocket pump panic (from client %v): %v\n%s", fromClient, r, debug.Stack())
			err = &WebSocketClose{Code: websocket.CloseInternalServerErr, Reason: "internal_error", Client: fromClient}
		}
	}()
	send := func(kind int, data []byte) error { return to.WriteMessage(kind, data) }
	for {
		var kind int
		var msg []byte
		var reader io.Reader
		var err error
		if relay != nil {
			kind, msg, err = from.ReadMessage()
		} else {
			kind, reader, err = from.NextReader()
		}
		if err != nil {
			switch {
			case websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway):
				return nil
			case errors.Is(err, websocket.ErrReadLimit):
				return &WebSocketClose{Code: websocket.CloseMessageTooBig, Reason: "message_too_big", Client: fromClient}
			}
			return err
		}
		if relay != nil {
			if fromClient {
				err = relay.Client(kind, msg, send)
			} else {
				err = relay.Server(kind, msg, send)
			}
			if err != nil {
				return err
			}
			continue
		}
		writer, err := to.NextWriter(kind)
		if err != nil {
			return err
		}
		if _, err := io.Copy(writer, reader); err != nil {
			return err
		}
		if err := writer.Close(); err != nil {
			return err
		}
	}
}

// serve answers a WebSocket upgrade, in a tunnel or in absolute form. Addons
// judge the handshake in Requestheaders and may answer it themselves; then an
// addon may take over the messages with a relay (WebSocketRelayer). The flow
// lives until the session ends.
func (h *webSocketHandler) serve(res http.ResponseWriter, req *http.Request) {
	f := newFlow()
	f.Request = newRequest(req)
	f.ConnContext = req.Context().Value(connContextKey).(*ConnContext)
	f.ConnContext.FlowCount.Add(1)
	defer f.finish()

	for _, addon := range h.proxy.Addons {
		addon.Requestheaders(f)
		if f.Response != nil {
			for key, vals := range f.Response.Header {
				for _, v := range vals {
					res.Header().Add(key, v)
				}
			}
			res.WriteHeader(f.Response.StatusCode)
			if len(f.Response.Body) > 0 {
				_, _ = res.Write(f.Response.Body)
			}
			return
		}
	}
	var relay WebSocketRelay
	for _, addon := range h.proxy.Addons {
		if r, ok := addon.(WebSocketRelayer); ok {
			if relay = r.WebSocketRelay(f); relay != nil {
				break
			}
		}
	}
	var err error
	if relay != nil {
		defer func() {
			if recovered := recover(); recovered != nil {
				// Preserve net/http's panic handling, but report a failed relay session.
				relay.End(&WebSocketClose{Code: websocket.CloseInternalServerErr, Reason: "internal_error"})
				panic(recovered)
			}
			relay.End(err)
		}()
	}
	err = h.handleWSS(res, req, f, relay)
	if err != nil {
		log.Errorf("handleWSS error: %v", err)
	}
}

func (h *webSocketHandler) handleWSS(res http.ResponseWriter, req *http.Request, f *Flow, relay WebSocketRelay) error {
	target := *f.Request.URL
	switch target.Scheme {
	case "http", "ws":
		target.Scheme = "ws"
	case "https", "wss":
		target.Scheme = "wss"
	default:
		writeUpgradeFailure(res, http.StatusBadRequest, "unsupported_scheme")
		return errors.New("unsupported websocket scheme")
	}
	target.User = nil
	// Bound the entire upstream setup, including a configured proxy handshake.
	ctx, cancel := context.WithTimeout(req.Context(), wsHandshakeTimeout)
	defer cancel()
	dialReq := req.Clone(ctx)
	dialReq.URL = &target
	dialReq.Host = target.Host

	connCtx := req.Context().Value(connContextKey).(*ConnContext)

	// 步骤 1: 获取上游连接
	plainConn, err := h.proxy.getUpstreamConn(ctx, dialReq)
	if err != nil {
		writeUpstreamFailure(res, nil, err)
		return err
	}

	// 步骤 2: 创建并初始化 ServerConn
	serverConn := newServerConn()
	serverConn.Address = helper.CanonicalAddr(&target)
	serverConn.Conn = &wrapServerConn{
		Conn:    plainConn,
		proxy:   h.proxy,
		connCtx: connCtx,
	}
	// Close any eagerly-dialed CONNECT or prior HTTP upstream before replacing
	// connCtx.ServerConn; otherwise wrapClientConn.Close loses its reference.
	if prev := connCtx.ServerConn; prev != nil && prev.Conn != nil {
		_ = prev.Conn.Close()
	}
	connCtx.ServerConn = serverConn
	wsOwned := false
	defer func() {
		if !wsOwned {
			_ = serverConn.Conn.Close()
		}
	}()

	// 步骤 3: 调用 addon 的 ServerConnected 回调
	for _, addon := range connCtx.proxy.Addons {
		addon.ServerConnected(connCtx)
	}

	// 步骤 4: 创建 Dialer，使用自定义 NetDial
	var dialed atomic.Bool
	dialer := &websocket.Dialer{
		NetDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if dialed.Swap(true) {
				return nil, errPinnedTransport
			}
			return serverConn.Conn, nil
		},
		HandshakeTimeout: wsHandshakeTimeout,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: h.proxy.Opts.SslInsecure,
		},
	}

	upstreamHeader := cloneHeaderWithoutWSHandshake(req.Header)
	serverWS, response, err := dialer.DialContext(ctx, target.String(), upstreamHeader)
	if err != nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		_ = serverConn.Conn.Close()
		writeUpstreamFailure(res, response, err)
		return err
	}
	wsOwned = true
	defer serverWS.Close()

	// No extension is negotiated on either side: the upstream handshake
	// drops Sec-WebSocket-Extensions and the client upgrade refuses
	// compression, so a compressed (RSV1) frame is a protocol error that
	// closes the session instead of reaching a relay unread.
	upgrader := &websocket.Upgrader{
		ReadBufferSize:    1024,
		WriteBufferSize:   1024,
		EnableCompression: false,
		CheckOrigin: func(r *http.Request) bool {
			return true // 代理模式下总是允许
		},
	}

	// A rejected upgrade must not reuse the WebSocket-only upstream as HTTP.
	res.Header().Set("Connection", "close")
	clientWS, err := upgrader.Upgrade(res, req, nil)
	if err != nil {
		log.Errorf("Failed to upgrade client connection: %v", err)
		return err
	}
	defer clientWS.Close()

	log.Debugf("Client WSS upgraded successfully")

	f.WebSocket = newWebSocketData()
	for _, addon := range h.proxy.Addons {
		addon.WebSocketStart(f)
	}

	// 双向转发消息
	return h.forwardMessages(clientWS, serverWS, f, relay)
}

// writeUpgradeFailure answers an upgrade the proxy could not open upstream.
func writeUpgradeFailure(res http.ResponseWriter, status int, reason string) {
	res.Header().Set("Connection", "close")
	res.Header().Set("Content-Type", "application/json")
	res.WriteHeader(status)
	_ = json.NewEncoder(res).Encode(struct {
		Reason string `json:"reason"`
	}{reason})
}

func writeUpstreamFailure(res http.ResponseWriter, response *http.Response, err error) {
	var timeout net.Error
	switch {
	case response != nil:
		log.Warnf("websocket upstream refused upgrade: status %d", response.StatusCode)
		writeUpgradeFailure(res, http.StatusBadGateway, "upstream_refused_upgrade")
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()):
		writeUpgradeFailure(res, http.StatusGatewayTimeout, "upstream_timeout")
	default:
		writeUpgradeFailure(res, http.StatusBadGateway, "upstream_unavailable")
	}
}
