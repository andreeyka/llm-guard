package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine/internal/protocol"
)

func TestLifecycleFinishReleasesReferences(t *testing.T) {
	e := &Engine{deps: Dependencies{Clock: time.Now}}
	e.active.Add(1)
	x := &Exchange{e: e, p: &Policy{}, masked: true}
	x.capture[0] = capturedStage{body: []byte("private body")}
	s := &Stream{x: x, mode: streamPass, undecided: []byte("private prefix")}
	tail := s.Finish(context.Background(), StreamEnd{Kind: CleanEOF})
	if len(tail.Output) != 1 || string(tail.Output[0]) != "private prefix" || s.final.Output != nil {
		t.Fatal("stream completion must return its tail without retaining it")
	}
	s.ws = &protocol.WireStream{}
	x.stream = s
	if r := x.Finish(context.Background(), Delivery{}); !r.Done {
		t.Fatalf("finish: %+v", r)
	}
	if x.capture[0].body != nil || s.ws != nil || s.undecided != nil {
		t.Fatal("finished exchange retains response or capture buffers")
	}
}

func TestLifecycleOversizeCaptureAllocations(t *testing.T) {
	e := &Engine{deps: Dependencies{Clock: time.Now}}
	p := &Policy{budget: BudgetPolicy{MaxBodyBytes: 64}, capture: CapturePolicy{Mode: CaptureOriginals, MaxBodyBytes: 2 << 20}}
	var measured [2]float64
	for i, size := range []int{128, 1 << 20} {
		body := []byte(`{"mcp_servers":[{"authorization_token":"private"}],"padding":"` + strings.Repeat("x", size) + `"}`)
		measured[i] = testing.AllocsPerRun(5, func() {
			x := &Exchange{e: e, p: p, format: Claude, op: Generate}
			x.capture[0] = newStage(p.capture)
			f := x.mask(context.Background(), Document{Format: Claude, Operation: Generate, Body: body})
			if f == nil || f.Code != CodeBodyLimit || len(x.capture[0].body) != 0 {
				t.Fatal("oversize body parsed or captured")
			}
		})
	}
	if measured[1] > measured[0] {
		t.Fatalf("allocations grow with body size: %v", measured)
	}
}
