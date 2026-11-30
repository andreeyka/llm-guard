package engine_test

import (
	"fmt"
	"testing"

	"github.com/andreeyka/llm-guard/engine"
)

func TestLifecycleUnrestoredPlainResponse(t *testing.T) {
	for _, observe := range []bool{false, true} {
		for _, status := range []int{200, 500} {
			t.Run(fmt.Sprintf("observe=%t/status=%d", observe, status), func(t *testing.T) {
				w := newWorld(t, withSpec(func(s *engine.PolicySpec) {
					if observe {
						s.Mode = engine.ObserveMode
					}
				}))
				op := engine.CountTokens
				if observe {
					op = engine.Generate
				}
				request := engine.Document{Format: engine.OpenAIChat, Operation: op, Body: []byte(chatRequest("hello", true))}
				makeExchange := func() *engine.Exchange {
					x := w.beginWith(engine.BeginRequest{Format: engine.OpenAIChat, Operation: op, Streaming: true})
					if r := x.Mask(bg, request); r.Fault != nil {
						t.Fatal(r.Fault)
					}
					t.Cleanup(func() { x.Finish(bg, engine.Delivery{}) })
					return x
				}
				info := engine.ResponseInfo{Format: engine.OpenAIChat, StatusCode: status, MediaType: "text/plain", Framing: engine.Auto}
				r := makeExchange().Restore(bg, info, []byte("plain answer"))
				output, end := run(t, w.stream(makeExchange(), info), "plain answer")
				want := engine.Deliver
				if status == 500 {
					want = engine.PassUpstream
				}
				if r.Action != want || end.Action != want || r.Partial != (status == 500) || end.Partial != (status == 500) || string(r.Body) != "plain answer" || output != "plain answer" {
					t.Fatalf("buffer=%+v stream=%+v output=%q", r, end, output)
				}
			})
		}
	}
}

func TestLifecycleWhitespaceJSONResponseMatrix(t *testing.T) {
	w := newWorld(t)
	for _, media := range []string{"application/json", "text/event-stream"} {
		for _, framing := range []engine.Framing{engine.Auto, engine.JSONDocument} {
			for _, body := range []string{" ", " \n\t"} {
				t.Run(fmt.Sprintf("%s/%d/%q", media, framing, body), func(t *testing.T) {
					x, _ := w.streamedChat(email)
					y, _ := w.streamedChat(email)
					defer x.Finish(bg, engine.Delivery{})
					defer y.Finish(bg, engine.Delivery{})
					info := engine.ResponseInfo{Format: engine.OpenAIChat, StatusCode: 200, MediaType: media, Framing: framing}
					r := x.Restore(bg, info, []byte(body))
					out, end := run(t, w.stream(y, info), body)
					if r.Action != end.Action || r.Partial != end.Partial || string(r.Body) != out || (r.Fault == nil) != (end.Fault == nil) {
						t.Fatalf("buffer=%+v stream=%+v output=%q", r, end, out)
					}
				})
			}
		}
	}
}
