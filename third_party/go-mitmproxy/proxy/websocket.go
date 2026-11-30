package proxy

import (
	"bufio"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	log "github.com/sirupsen/logrus"
)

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

// connResponseWriter 自定义 ResponseWriter，包装 net.Conn
// 用于让 websocket.Upgrader 能够升级连接
type connResponseWriter struct {
	conn        net.Conn
	header      http.Header
	statusCode  int
	wroteHeader bool
}

func newConnResponseWriter(conn net.Conn) *connResponseWriter {
	return &connResponseWriter{
		conn:   conn,
		header: make(http.Header),
	}
}

func (w *connResponseWriter) Header() http.Header {
	return w.header
}

func (w *connResponseWriter) Write(data []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.conn.Write(data)
}

func (w *connResponseWriter) WriteHeader(statusCode int) {
	w.wroteHeader = true
	w.statusCode = statusCode
}

// Hijack 劫持连接，返回底层的 net.Conn 和 bufio.ReadWriter
// websocket.Upgrader.Upgrade() 需要调用这个方法
func (w *connResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	buf := bufio.NewReadWriter(bufio.NewReader(w.conn), bufio.NewWriter(w.conn))
	return w.conn, buf, nil
}

// handle 处理 WebSocket 连接
// serverConn: 与服务器的连接（已经建立 TCP 连接）
// clientConn: 与客户端的连接（已经完成 CONNECT，客户端发送了 WebSocket 握手请求）
func (h *webSocketHandler) handle(serverConn, clientConn net.Conn, f *Flow) error {
	// 步骤 1: 读取客户端握手请求
	buf := bufio.NewReader(clientConn)
	clientReq, err := http.ReadRequest(buf)
	if err != nil {
		log.Errorf("Failed to read client handshake: %v", err)
		return err
	}

	log.Debugf("Client WebSocket handshake: %s %s", clientReq.Method, clientReq.URL.Path)

	// 步骤 2: 使用 Dialer 连接到服务器
	dialer := &websocket.Dialer{
		NetDial: func(network, addr string) (net.Conn, error) {
			return serverConn, nil
		},
		// 使用已有的连接，不需要重新拨号
		HandshakeTimeout: 0,
	}

	serverURL := "ws://" + clientReq.Host + clientReq.URL.RequestURI()
	log.Debugf("Connecting to server: %s", serverURL)

	// Dialer 会自动添加所有必需的 WebSocket 握手头
	// 我们不传递 clientReq.Header，避免重复头的错误
	serverWS, _, err := dialer.Dial(serverURL, nil)
	if err != nil {
		log.Errorf("Failed to dial server: %v", err)
		return err
	}
	defer serverWS.Close()

	log.Debugf("Server WebSocket connected, subprotocol: %s", serverWS.Subprotocol())

	// 步骤 3: 使用 Upgrader 升级客户端连接
	respWriter := newConnResponseWriter(clientConn)

	upgrader := &websocket.Upgrader{
		ReadBufferSize:  1024,
		WriteBufferSize: 1024,
		CheckOrigin: func(r *http.Request) bool {
			return true // 代理模式下总是允许
		},
	}

	clientWS, err := upgrader.Upgrade(respWriter, clientReq, nil)
	if err != nil {
		log.Errorf("Failed to upgrade client connection: %v", err)
		return err
	}
	defer clientWS.Close()

	log.Debugf("Client WebSocket upgraded successfully")

	wsData := newWebSocketData()
	f.WebSocket = wsData

	for _, addon := range h.proxy.Addons {
		addon.WebSocketStart(f)
	}

	// 步骤 4: 双向转发消息
	return h.forwardMessages(clientWS, serverWS, f, nil)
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
	send := func(kind int, data []byte) error { return to.WriteMessage(kind, data) }
	for {
		kind, msg, err := from.ReadMessage()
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
		f.WebSocket.addMessage(kind, msg, fromClient)
		for _, addon := range h.proxy.Addons {
			addon.WebSocketMessage(f)
		}
		if err := to.WriteMessage(kind, msg); err != nil {
			log.Errorf("WebSocket write error (from client %v): %v", fromClient, err)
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
	err := h.handleWSS(res, req, f, relay)
	if err != nil {
		log.Errorf("handleWSS error: %v", err)
	}
	if relay != nil {
		relay.End(err)
	}
}

func (h *webSocketHandler) handleWSS(res http.ResponseWriter, req *http.Request, f *Flow, relay WebSocketRelay) error {
	// 修复 WebSocket URL，确保包含完整的 scheme 和 host
	// A plain tunnel carries ws; the attacker marks it with an http URL.
	scheme := "wss://"
	if req.URL.Scheme == "http" || req.URL.Scheme == "ws" {
		scheme = "ws://"
	}
	serverURL := scheme + req.Host + req.URL.RequestURI()
	log.Debugf("Connecting to WSS server: %s", serverURL)
	if parsedURL, err := url.Parse(serverURL); err == nil {
		req.URL = parsedURL
	}

	connCtx := req.Context().Value(connContextKey).(*ConnContext)

	// 步骤 1: 获取上游连接
	plainConn, err := h.proxy.getUpstreamConn(req.Context(), req)
	if err != nil {
		log.Errorf("Failed to get upstream connection: %v", err)
		return err
	}

	// 步骤 2: 创建并初始化 ServerConn
	serverConn := newServerConn()
	serverConn.Address = req.Host
	serverConn.Conn = &wrapServerConn{
		Conn:    plainConn,
		proxy:   h.proxy,
		connCtx: connCtx,
	}
	connCtx.ServerConn = serverConn

	// 步骤 3: 调用 addon 的 ServerConnected 回调
	for _, addon := range connCtx.proxy.Addons {
		addon.ServerConnected(connCtx)
	}

	// 步骤 4: 创建 Dialer，使用自定义 NetDial
	dialer := &websocket.Dialer{
		NetDial: func(network, addr string) (net.Conn, error) {
			return serverConn.Conn, nil
		},
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: h.proxy.Opts.SslInsecure,
		},
	}

	upstreamHeader := cloneHeaderWithoutWSHandshake(req.Header)
	serverWS, _, err := dialer.Dial(serverURL, upstreamHeader)
	if err != nil {
		log.Errorf("Failed to dial WSS server: %v", err)
		return err
	}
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
