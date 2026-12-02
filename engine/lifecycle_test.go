package engine_test

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine"
)

func TestFormatMismatchCaptureRedactsCredential(t *testing.T) {
	for _, mode := range []engine.CaptureMode{engine.CaptureOriginals, engine.CaptureRedacted} {
		t.Run(string(mode), func(t *testing.T) {
			w := newWorld(t, withSpec(func(s *engine.PolicySpec) { s.Capture.Mode = mode }))
			x := w.begin(engine.OpenAIChat, false)
			r := x.Mask(bg, doc(engine.Claude, `{"mcp_servers":[{"authorization_token":"opaque-canary"}],"messages":[]}`))
			fault(t, r.Fault, engine.CodeFormatMismatch)
			c := w.sink.last(t, engine.EventRequest).Capture.OriginalRequest
			if bytes.Contains(c.Body, []byte("opaque-canary")) || !bytes.Contains(c.Body, []byte("[provider_credential]")) {
				t.Fatalf("credential capture: %+v", c)
			}
			x.Finish(bg, engine.Delivery{})
		})
	}
}

func TestBodyLimitIsCheckedBeforeCapture(t *testing.T) {
	w := newWorld(t, withSpec(func(s *engine.PolicySpec) { s.Budget.MaxBodyBytes = 64 }))
	for _, size := range []int{128, 1 << 20} {
		x := w.begin(engine.Claude, false)
		body := `{"messages":[],"padding":"` + strings.Repeat("x", size) + `"}`
		r := x.Mask(bg, doc(engine.OpenAIChat, body))
		fault(t, r.Fault, engine.CodeBodyLimit)
		c := w.sink.last(t, engine.EventRequest).Capture.OriginalRequest
		if c.Available || len(c.Body) != 0 || !c.TotalBytesKnown || c.TotalBytes != uint64(len(body)) {
			t.Fatalf("oversize capture: %+v", c)
		}
		x.Finish(bg, engine.Delivery{})
	}
}

func TestCacheScopeIsInjective(t *testing.T) {
	w := newWorld(t, withCache())
	scopes := []engine.Scope{{Tenant: "t\x00c", Client: "d", Backend: "b"}, {Tenant: "t", Client: "c\x00d", Backend: "b"}}
	for i, scope := range scopes {
		x := w.beginWith(engine.BeginRequest{Format: engine.OpenAIChat, Scope: scope})
		w.mask(x, engine.OpenAIChat, chatRequest(email, false))
		timing := w.sink.last(t, engine.EventRequest).Timing
		if i == 1 && (timing.CacheHit == nil || *timing.CacheHit) {
			t.Fatalf("unexpected cache reuse: %+v", timing)
		}
		x.Finish(bg, engine.Delivery{})
	}
}

func TestWhitespaceIsNotStreamProgress(t *testing.T) {
	for _, framing := range []engine.Framing{engine.RawSSE, engine.Auto, engine.JSONDocument} {
		for _, chunk := range []string{" \n", "\t", " \t\r\n"} {
			t.Run(fmt.Sprintf("%d/%q", framing, chunk), func(t *testing.T) {
				w := newWorld(t, withSpec(func(s *engine.PolicySpec) { s.Budget.StreamIdleTimeout = time.Second }))
				x, _ := w.streamedChat(email)
				info := sseInfo(engine.OpenAIChat)
				info.Framing = framing
				s := w.stream(x, info)
				w.advance(600 * time.Millisecond)
				s.Push(bg, []byte(chunk))
				w.advance(600 * time.Millisecond)
				r := s.Push(bg, []byte(chunk))
				fault(t, r.Fault, engine.CodeIdleTimeout)
				if r.Action != engine.Abort {
					t.Fatalf("idle: %+v", r)
				}
				x.Finish(bg, engine.Delivery{})
			})
		}
	}
}

func TestRestoreAndStreamClassifyAlike(t *testing.T) {
	w := newWorld(t)
	for _, media := range []string{"application/json", "application/problem+json", "text/event-stream", "text/plain", ""} {
		for _, framing := range []engine.Framing{engine.RawSSE, engine.JSONDocument, engine.Auto} {
			for _, status := range []int{200, 500} {
				for _, sse := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/%d/%d/sse=%t", media, framing, status, sse), func(t *testing.T) {
						x, tok := w.streamedChat(email)
						y, _ := w.streamedChat(email)
						body := `{"choices":[{"index":0,"message":{"content":` + quote(tok[0]) + `},"delta":{"content":` + quote(tok[0]) + `},"finish_reason":"stop"}]}`
						if sse {
							body = chatFrame(0, tok[0]) + chatEnd(0) + chatDone
						}
						info := engine.ResponseInfo{Format: engine.OpenAIChat, StatusCode: status, Framing: framing, MediaType: media}
						r := x.Restore(bg, info, []byte(body))
						got, end := run(t, w.stream(y, info), body)
						admitted := status == 200 && media != "text/plain" && media != ""
						correct := framing == engine.Auto || (framing == engine.RawSSE) == sse
						if admitted && correct {
							if r.Action != engine.Deliver || end.Action != engine.Deliver || !strings.Contains(string(r.Body), email) || !strings.Contains(got, email) {
								t.Fatalf("restore=%+v stream=%+v output=%q", r, end, got)
							}
						} else {
							if admitted {
								fault(t, r.Fault, engine.CodeRestoreFailed)
							}
							if r.Action != engine.PassUpstream || end.Action != engine.PassUpstream || string(r.Body) != body || got != body {
								t.Fatalf("pass: restore=%+v stream=%+v output=%q", r, end, got)
							}
						}
						x.Finish(bg, engine.Delivery{})
						y.Finish(bg, engine.Delivery{})
					})
				}
			}
		}
	}
}

func TestVerifyChecksStateBeforeHashing(t *testing.T) {
	assertVerifyChecksBeforeHashing(t)
	w := newWorld(t)
	x := w.begin(engine.OpenAIChat, false)
	w.mask(x, engine.OpenAIChat, chatRequest(email, false))
	x.Finish(bg, engine.Delivery{})
	fault(t, x.Verify(bg, doc(engine.Claude, strings.Repeat("x", 1<<20))).Fault, engine.CodeInvalidState)
}

func TestFinishDropsCapturedBodies(t *testing.T) {
	w := newWorld(t)
	x, tok := w.streamedChat(email)
	s := w.stream(x, sseInfo(engine.OpenAIChat))
	s.Push(bg, []byte(chatFrame(0, tok[0])+chatEnd(0)+chatDone))
	s.Finish(bg, engine.StreamEnd{Kind: engine.CleanEOF})
	first := x.Finish(bg, engine.Delivery{Outcome: engine.DeliverySucceeded})
	if x.Digest() != [32]byte{} || x.Body() != nil {
		t.Fatal("finished exchange retains body authority")
	}
	if again := x.Finish(bg, engine.Delivery{}); again != first {
		t.Fatalf("completion changed: %+v %+v", first, again)
	}
	if again := s.Finish(bg, engine.StreamEnd{Kind: engine.CleanEOF}); len(again.Output) != 0 || again.PendingBytes != 0 {
		t.Fatalf("repeated output: %+v", again)
	}
}

func TestLifecycleAutoBOMDoesNotExtendIdle(t *testing.T) {
	for _, chunks := range [][]string{{"\xef\xbb\xbf", " "}, {"\xef", "\xbb", "\xbf"}, {"\xef\xbb\xbf: keep-alive\n\n", " "}} {
		w := newWorld(t, withSpec(func(s *engine.PolicySpec) { s.Budget.StreamIdleTimeout = time.Second }))
		x, _ := w.streamedChat(email)
		info := sseInfo(engine.OpenAIChat)
		info.Framing = engine.Auto
		s := w.stream(x, info)
		w.advance(600 * time.Millisecond)
		for _, chunk := range chunks {
			s.Push(bg, []byte(chunk))
		}
		w.advance(600 * time.Millisecond)
		fault(t, s.Push(bg, []byte(" ")).Fault, engine.CodeIdleTimeout)
		x.Finish(bg, engine.Delivery{})
	}
}
