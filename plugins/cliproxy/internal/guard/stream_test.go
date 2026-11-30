package guard

import (
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func (h *harness) startStream(id, format string) {
	h.t.Helper()
	out := h.before(id, format, nil)
	if out.Terminate {
		h.t.Fatalf("before refused: %s", out.ResponseBody)
	}
	var hdr executorStreamHeaders
	if perr := h.call(pluginabi.MethodExecutorExecuteStream, h.executorReq(id, format, out.Body, nil), &hdr); perr != nil {
		h.t.Fatalf("execute_stream: %+v", perr)
	}
	if hdr.Headers.Get("Content-Type") == "" {
		h.t.Fatal("no stream headers")
	}
}

// startStreamBody runs execute_stream with an already admitted body.
func (h *harness) startStreamBody(id, format string, body []byte) {
	h.t.Helper()
	var hdr executorStreamHeaders
	if perr := h.call(pluginabi.MethodExecutorExecuteStream, h.executorReq(id, format, body, nil), &hdr); perr != nil {
		h.t.Fatalf("execute_stream: %+v", perr)
	}
}

func reads(parts ...string) []pluginapi.HostModelStreamReadResponse {
	out := make([]pluginapi.HostModelStreamReadResponse, len(parts))
	for i, p := range parts {
		out[i] = pluginapi.HostModelStreamReadResponse{Payload: []byte(p)}
	}
	return out
}

func TestStreamRestoresAndClosesBoth(t *testing.T) {
	h := newHarness(t, "")
	h.eng.holdBytes = "[dlp:"
	h.host.chunks = append(reads("data: token [dlp:", "secret:FAKE0001] ok\n\n"), pluginapi.HostModelStreamReadResponse{Done: true})
	h.startStream("r1", "claude")
	closed := h.host.waitClosed(t)
	if closed.ErrorDetail != nil {
		t.Fatalf("clean stream closed with error %+v", closed.ErrorDetail)
	}
	if got := h.host.emittedText(); !strings.Contains(got, secret) || strings.Contains(got, marker) {
		t.Fatalf("emitted %q", got)
	}
	if h.host.nestedClosed.Load() != 1 {
		t.Fatalf("nested stream_close called %d times", h.host.nestedClosed.Load())
	}
	h.host.assertNoUpstreamSecret(t)
	h.complete("r1", pluginapi.RequestCompletionSucceeded)
	waitFor(t, func() bool { return len(h.eng.all()[0].finished()) == 1 })
}

func TestStreamHeldTailFlushedAtEOF(t *testing.T) {
	h := newHarness(t, "")
	h.eng.holdBytes = "[dlp:secr"
	h.host.chunks = reads("data: FRAG tail cut [dlp:secr") // cut stream, no final event (03 F2)
	h.startStream("r1", "openai")
	h.host.waitClosed(t)
	if got := h.host.emittedText(); !strings.Contains(got, "tail cut [dlp:secr") {
		t.Fatalf("held tail lost: %q", got)
	}
	if h.p.counters.get("partial") == 0 {
		t.Fatal("pass-upstream tail not marked partial")
	}
}

func TestStreamUpstreamErrorIsNotSuccess(t *testing.T) {
	h := newHarness(t, "")
	h.host.chunks = []pluginapi.HostModelStreamReadResponse{{Payload: []byte("data: x\n\n")}, {Done: true, Error: "upstream stream closed before [DONE]"}}
	h.startStream("r1", "openai")
	c := h.host.waitClosed(t)
	if c.ErrorDetail == nil || c.ErrorDetail.Code != pluginabi.ErrorCodeStreamTruncated {
		t.Fatalf("upstream failure closed as success: %+v", c)
	}
	if ends := h.eng.all()[0].streamEnds; len(ends) != 1 || ends[0].Kind != engine.UpstreamFailure {
		t.Fatalf("%+v", ends)
	}
}

func TestStreamAbortClosesWithError(t *testing.T) {
	h := newHarness(t, "")
	h.eng.pushAbort = true
	h.host.chunks = reads("data: x\n\n", "data: y\n\n")
	h.startStream("r1", "openai")
	c := h.host.waitClosed(t)
	if c.ErrorDetail == nil || h.host.emittedText() != "" || h.host.nestedClosed.Load() != 1 {
		t.Fatalf("close=%+v emitted=%q", c, h.host.emittedText())
	}
}

func TestStreamPanicRecovered(t *testing.T) {
	h := newHarness(t, "")
	h.eng.panicPush = true
	h.host.chunks = reads("data: x\n\n")
	h.startStream("r1", "openai")
	c := h.host.waitClosed(t)
	if c.ErrorDetail == nil || strings.Contains(c.Error, secret) || h.p.counters.get("panic:stream") != 1 || h.host.nestedClosed.Load() != 1 {
		t.Fatalf("close=%+v", c)
	}
	// The plugin keeps serving.
	h.host.chunks, h.host.reads, h.eng.panicPush = reads("data: ok\n\n"), 0, false
	h.startStream("r2", "openai")
	h.host.waitClosed(t)
}

func TestStreamClientGone(t *testing.T) {
	h := newHarness(t, "")
	h.host.emitErr = true
	h.host.chunks = reads("data: a\n\n", "data: b\n\n", "data: c\n\n")
	h.startStream("r1", "openai")
	h.host.waitClosed(t)
	if ends := h.eng.all()[0].streamEnds; len(ends) != 1 || ends[0].Kind != engine.ClientCanceled {
		t.Fatalf("%+v", ends)
	}
	if h.host.nestedClosed.Load() != 1 {
		t.Fatal("nested stream not closed on client cancel")
	}
}

func TestStreamIdleTimeoutClosesNested(t *testing.T) {
	h := newHarness(t, "limits: {stream_idle_timeout: 30ms}\n")
	h.register("limits: {stream_idle_timeout: 30ms}\n")
	h.host.blockRead = make(chan struct{})
	h.startStream("r1", "openai")
	c := h.host.waitClosed(t)
	if c.ErrorDetail == nil || c.ErrorDetail.HTTPStatus != 504 {
		t.Fatalf("%+v", c)
	}
	if ends := h.eng.all()[0].streamEnds; len(ends) != 1 || ends[0].Kind != engine.DeadlineExceeded {
		t.Fatalf("%+v", ends)
	}
}

func TestCompletionWaitsForStream(t *testing.T) {
	h := newHarness(t, "")
	h.host.blockRead = make(chan struct{})
	h.startStream("r1", "openai")
	x := h.eng.all()[0]
	h.complete("r1", pluginapi.RequestCompletionCanceled) // cancels the stream
	h.host.waitClosed(t)
	waitFor(t, func() bool { return len(x.finished()) == 1 })
	if len(x.streamEnds) != 1 || x.streamEnds[0].Kind != engine.ClientCanceled {
		t.Fatalf("Stream.Finish must precede Exchange.Finish: %+v", x.streamEnds)
	}
	if d := x.finished()[0]; d.Outcome != engine.DeliveryCanceled {
		t.Fatalf("%+v", d)
	}
}

func TestQuiesceDrainsStreams(t *testing.T) {
	h := newHarness(t, "")
	h.host.readDelay = 50 * time.Millisecond
	h.host.chunks = reads("data: a\n\n", "data: b\n\n")
	h.startStream("r1", "openai")
	h.complete("r1", pluginapi.RequestCompletionSucceeded)
	start := time.Now()
	h.call(pluginabi.MethodPluginQuiesce, struct{}{}, nil)
	if time.Since(start) < 50*time.Millisecond || h.p.runtime().active() != 0 {
		t.Fatalf("quiesce returned before the stream drained (active=%d)", h.p.runtime().active())
	}
	if out := h.before("r2", "openai", nil); !out.Terminate {
		t.Fatal("admission while draining")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
