package guard

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/andreeyka/llm-guard/console/endpoints"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/gorilla/websocket"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
)

// WebSocketRelay takes over a WebSocket session the addon admitted at its
// headers (Requestheaders): an upgrade to an operation whose registry entry
// names a WebSocket protocol. Every other session is not the addon's.
func (a *Addon) WebSocketRelay(f *proxy.Flow) proxy.WebSocketRelay {
	v, ok := a.flows.LoadAndDelete(f)
	if !ok {
		return nil
	}
	fl := v.(*flow)
	if fl.socket == nil {
		a.flows.Store(f, fl)
		return nil
	}
	return &socket{a: a, upgrade: f.Request, fl: fl, proto: *fl.socket}
}

// socket relays one WebSocket session through the engine. Each client
// message the protocol masks is one exchange: Begin and Mask on the message,
// then the server events up to an end event stream through Push into the
// client, and Finish publishes history before the next message is read.
// Nothing else crosses the relay: a message it cannot mask is refused under
// on_unsupported and, under block, closes the session unsent.
type socket struct {
	a       *Addon
	upgrade *proxy.Request // the handshake: scope, endpoint, journal path
	fl      *flow          // the admitted upgrade: generation, endpoint, context
	proto   endpoints.WebSocket

	// mu orders the two directions around a turn: a client message is
	// masked only after the previous answer finished and published its
	// history, which happens before its end event leaves the lock.
	mu   sync.Mutex
	turn *turn
	n    int // messages journaled so far
	// last is the session's latest response the provider keeps, the one a
	// continue message continues; lost marks a message the provider
	// answered without the relay learning that response (passed unmasked,
	// broken or closed answer): its continuation has no known parent.
	last string
	lost bool
}

// turn is the answer to one masked client message.
type turn struct {
	fl      *flow
	stream  *engine.Stream
	written uint64        // engine output bytes the client accepted
	done    chan struct{} // closed when the answer ends
}

func (s *socket) MaxMessageBytes() int64 { return s.a.cfg.MaxBodyBytes }

// Client masks a message the protocol names for masking, forwards one it
// declares free of model text, and refuses everything else.
func (s *socket) Client(kind int, data []byte, send proxy.WebSocketSend) error {
	fl := s.message(len(data))
	typ, reason := s.messageType(kind, data)
	if reason == "" {
		switch s.proto.Client[typ].Action {
		case endpoints.WebSocketForward:
			if s.proto.Forwardable(typ, data) {
				return send(kind, data)
			}
			reason = "websocket_unexpected_member"
		case endpoints.WebSocketMask:
			return s.mask(fl, data, false, send)
		case endpoints.WebSocketContinue:
			return s.mask(fl, data, true, send)
		default:
			reason = "websocket_unknown_message"
		}
	}
	return s.refused(fl, kind, data, reason, send)
}

// message opens the journal flow of the next client message.
func (s *socket) message(size int) *flow {
	s.mu.Lock()
	s.n++
	n := s.n
	s.mu.Unlock()
	up := s.fl
	fl := &flow{gen: up.gen, endpoint: up.endpoint, ctx: up.ctx, cancel: func() {}, format: engine.Format(s.proto.Format)}
	fl.corr = engine.Correlation{ExchangeID: cmp.Or(up.corr.ExchangeID, "websocket") + "/" + strconv.Itoa(n), HostRequestID: up.corr.ExchangeID}
	fl.record = journal.Exchange{Started: time.Now(), Method: websocketMethod, Path: s.upgrade.URL.EscapedPath(), Endpoint: up.record.Endpoint}
	if s.a.cfg.Mode == string(engine.MaskMode) {
		fl.record.MaskStyle = s.a.cfg.MaskStyle
	}
	fl.requestBytes = new(uint64(size))
	return fl
}

// websocketMethod is the journal method of a WebSocket message.
const websocketMethod = "WEBSOCKET"

// refused applies on_unsupported to a client message: pass forwards it as
// is and journals it as passed, a whole turn included; block closes the
// session with the reason before any of it is sent.
func (s *socket) refused(fl *flow, kind int, data []byte, reason string, send proxy.WebSocketSend) error {
	if fl.exchange == nil && s.a.capture.Mode == engine.CaptureOriginals {
		fl.original = data
	}
	if !s.a.refuse(fl, reason) {
		s.a.complete(fl, engine.Delivery{Outcome: engine.DeliveryRejected})
		return &proxy.WebSocketClose{Code: websocket.ClosePolicyViolation, Reason: reason}
	}
	if a := s.proto.Client[s.typeOf(kind, data)].Action; a == endpoints.WebSocketMask || a == endpoints.WebSocketContinue {
		s.mu.Lock()
		s.last, s.lost = "", true
		s.mu.Unlock()
	}
	err := send(kind, data)
	outcome := engine.DeliverySucceeded
	if err != nil {
		outcome = engine.DeliveryFailed
	} else {
		fl.forwarded = true
	}
	s.a.complete(fl, engine.Delivery{Outcome: outcome})
	return err
}

// mask runs one client message through an exchange and sends exactly the
// engine's body upstream, after the answer's stream is ready for its events.
// A message that continues implicitly continues the session's last response
// unless it names its parent itself.
func (s *socket) mask(fl *flow, data []byte, continues bool, send proxy.WebSocketSend) error {
	s.mu.Lock()
	if !s.await(fl.ctx) {
		// The protocol answers one message at a time; a message that
		// arrives while the answer before it does not end has no stream.
		s.mu.Unlock()
		return s.refused(fl, websocket.TextMessage, data, "websocket_overlapping_message", send)
	}
	r := engine.BeginRequest{Scope: s.a.scope(s.upgrade, fl.format, fl.gen.snap.Endpoints), Correlation: fl.corr, Format: fl.format, Operation: engine.Generate,
		EndpointID: fl.record.Endpoint, Streaming: true, ProviderRetains: s.proto.RetainsResponses}
	if continues {
		if s.lost && s.a.cfg.Mode == string(engine.MaskMode) {
			s.mu.Unlock()
			return s.refused(fl, websocket.TextMessage, data, engine.CodeMissingParent, send)
		}
		r.Continues = s.last
	}
	if fault := s.a.beginWith(fl.ctx, fl, r); fault != nil {
		s.mu.Unlock()
		return s.refused(fl, websocket.TextMessage, data, fault.Code, send)
	}
	ctx := withFlow(fl.ctx, fl)
	res := fl.exchange.Mask(ctx, engine.Document{Format: fl.format, Operation: engine.Generate, Body: data})
	reason, ok := s.a.masked(fl, res)
	var start engine.StreamStart
	if ok {
		start = fl.exchange.StartStream(ctx, engine.ResponseInfo{Format: fl.format, StatusCode: 200, Framing: engine.JSONDocument, MediaType: "application/json"})
		if start.Fault != nil {
			reason, ok = start.Fault.Code, false
		}
	}
	if !ok {
		s.mu.Unlock()
		return s.refused(fl, websocket.TextMessage, data, reason, send)
	}
	fl.forwarded, fl.identity = true, true
	t := &turn{fl: fl, stream: start.Stream, done: make(chan struct{})}
	s.turn = t
	s.mu.Unlock()
	if err := send(websocket.TextMessage, res.Body); err != nil {
		s.mu.Lock()
		s.end(t, engine.DeliveryFailed)
		s.mu.Unlock()
		return err
	}
	return nil
}

// await waits, for at most the protocol's turn_wait, until the answer in
// progress ends, as a create sent right after an interrupt waits for the
// interrupted response to end. The caller holds mu, and holds it again on
// return. The client direction reads nothing meanwhile, so at most one
// message waits; the answer goes on streaming to the client.
func (s *socket) await(ctx context.Context) bool {
	if s.turn == nil {
		return true
	}
	if s.proto.TurnWait <= 0 {
		return false
	}
	timer := time.NewTimer(s.proto.TurnWait)
	defer timer.Stop()
	// Only this direction starts answers, so none begins while it waits.
	done := s.turn.done
	s.mu.Unlock()
	select {
	case <-done:
	case <-timer.C:
	case <-ctx.Done():
	}
	s.mu.Lock()
	return s.turn == nil
}

// Server streams the events of the current answer through the engine and
// passes events outside an answer as they are: they reach only the client.
func (s *socket) Server(kind int, data []byte, send proxy.WebSocketSend) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.turn
	if t == nil {
		return send(kind, data)
	}
	ctx := withFlow(t.fl.ctx, t.fl)
	if kind != websocket.TextMessage || len(data) == 0 {
		// Not an event: the answer is broken. The engine hands back what it
		// holds as upstream bytes, then the message follows as it is.
		if err := s.deliver(t, t.stream.Finish(ctx, engine.StreamEnd{Kind: engine.UpstreamFailure}), send); err != nil {
			return err
		}
		s.end(t, engine.DeliveryFailed)
		return send(kind, data)
	}
	if err := s.deliver(t, t.stream.Push(ctx, data), send); err != nil {
		return err
	}
	if typ, _ := s.messageType(kind, data); !s.proto.Ends(typ) {
		return nil
	}
	if err := s.deliver(t, t.stream.Finish(ctx, engine.StreamEnd{Kind: engine.CleanEOF}), send); err != nil {
		return err
	}
	s.end(t, engine.DeliverySucceeded)
	return nil
}

// deliver writes the engine output of one stream call, one message per
// output element: under JSONDocument framing each element is one whole event,
// restored or as upstream sent it. A result the host boundary does not
// accept (acceptStream), Abort included, ends the session with nothing sent.
func (s *socket) deliver(t *turn, r engine.StreamResult, send proxy.WebSocketSend) error {
	if !acceptStream(t.fl, r) {
		reason := cmp.Or(t.fl.reason, engine.CodeUnavailable)
		t.fl.reason = reason
		slog.Warn("response withheld", "reason", reason)
		s.end(t, engine.DeliveryFailed)
		return &proxy.WebSocketClose{Code: websocket.CloseInternalServerErr, Reason: reason}
	}
	for _, b := range r.Output {
		if err := send(websocket.TextMessage, b); err != nil {
			s.end(t, engine.DeliveryFailed)
			return err
		}
		t.written += uint64(len(b))
	}
	return nil
}

// end finishes the current answer: the exchange publishes history for a
// delivered one and emits its final event. The caller holds mu.
func (s *socket) end(t *turn, outcome engine.Outcome) {
	if s.turn != t {
		return
	}
	s.turn = nil
	close(t.done)
	// The provider keeps the response whether or not its history was
	// published: the engine refuses a continuation of one it has no history
	// for (backend_required without a credential, missing_parent otherwise).
	c := s.a.complete(t.fl, engine.Delivery{Outcome: outcome, StatusCode: 200, WrittenBytes: t.written, WrittenBytesKnown: true})
	s.last, s.lost = c.Completed, c.Completed == ""
}

// End closes the session: an answer still open is canceled by a normal
// close and failed by anything else; it publishes nothing.
func (s *socket) End(err error) {
	// A message over max_body_bytes closed the session before the relay
	// read it: body_limit, as for HTTP. A client message is journaled as
	// blocked on its own; a server event fails the answer in progress.
	var closed *proxy.WebSocketClose
	tooBig := errors.As(err, &closed) && closed.Code == websocket.CloseMessageTooBig
	if tooBig && closed.Client {
		fl := s.message(0)
		fl.requestBytes = nil
		fl.status, fl.reason, fl.forwarded = statusBlocked, "body_limit", false
		s.a.complete(fl, engine.Delivery{Outcome: engine.DeliveryRejected})
	}
	s.mu.Lock()
	if t := s.turn; t != nil {
		outcome := engine.DeliveryFailed
		if err == nil {
			outcome = engine.DeliveryCanceled
		}
		if tooBig && !closed.Client {
			t.fl.reason = cmp.Or(t.fl.reason, "body_limit")
		}
		t.fl.reason = cmp.Or(t.fl.reason, "websocket_closed")
		s.end(t, outcome)
	}
	s.mu.Unlock()
	if err != nil {
		slog.Debug("websocket session closed", "endpoint", s.fl.record.Endpoint, "error", err)
	}
	s.fl.cancel()
}

// messageType reads the type member of a message, or names why the message
// cannot be read: a protocol message is one JSON object in a text message,
// with exactly one member that names its type (any spelling that differs
// only in case counts as a second one).
func (s *socket) messageType(kind int, data []byte) (string, string) {
	if kind != websocket.TextMessage {
		return "", "websocket_binary_message"
	}
	field := s.proto.TypeField
	d := json.NewDecoder(bytes.NewReader(data))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return "", "invalid_json"
	}
	typ, found := "", false
	for d.More() {
		t, err := d.Token()
		key, _ := t.(string)
		if err != nil {
			return "", "invalid_json"
		}
		if !strings.EqualFold(key, field) {
			if d.Decode(new(json.RawMessage)) != nil {
				return "", "invalid_json"
			}
			continue
		}
		if found || key != field || d.Decode(&typ) != nil {
			return "", "websocket_unknown_message"
		}
		found = true
	}
	if _, err := d.Token(); err != nil {
		return "", "invalid_json"
	}
	if _, err := d.Token(); err != io.EOF {
		return "", "invalid_json"
	}
	if !found {
		return "", "websocket_unknown_message"
	}
	return typ, ""
}

// typeOf is the protocol type of a message, empty when it has none.
func (s *socket) typeOf(kind int, data []byte) string {
	t, _ := s.messageType(kind, data)
	return t
}
