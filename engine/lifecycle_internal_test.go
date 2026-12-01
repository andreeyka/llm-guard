package engine

import (
	"context"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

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

func TestCapturedStageCredentialExpansionTruncation(t *testing.T) {
	// Short credential "x" expands to "[provider_credential]" (+20 bytes), pushing
	// the redacted body past MaxBodyBytes even while len(raw) <= MaxBodyBytes.
	raw := []byte(`{"mcp_servers":[{"authorization_token":"x"}],"messages":[{"role":"user","content":"мир"}]}`)
	redacted, ok := RedactProviderCredentials(Claude, raw)
	if !ok {
		t.Fatal("expected provider credentials to be located")
	}
	if len(redacted) <= len(raw) {
		t.Fatalf("expected credential expansion: raw=%d redacted=%d", len(raw), len(redacted))
	}

	// Choose a limit >= len(raw) and < len(redacted) that splits the 2-byte UTF-8 rune 'м' in "мир".
	idx := strings.Index(string(redacted), "мир")
	if idx < 0 {
		t.Fatalf("missing multi-byte text in %s", redacted)
	}
	limit := uint64(idx + 1) // mid-rune of 'м'
	if limit < uint64(len(raw)) || limit >= uint64(len(redacted)) {
		t.Fatalf("unexpected limit=%d raw=%d redacted=%d", limit, len(raw), len(redacted))
	}

	// CaptureOriginals: must report Truncated=true and trim to a valid UTF-8 rune boundary.
	origPolicy := CapturePolicy{Mode: CaptureOriginals, MaxBodyBytes: limit}
	origStage := newStage(origPolicy)
	if !origStage.addRequest(Claude, raw) {
		t.Fatal("expected credential presence")
	}
	if !origStage.truncated() {
		t.Fatal("expected truncated() == true when credential mark expanded body past limit")
	}
	gotOrig, omittedOrig := origStage.captured(origPolicy, nil)
	if omittedOrig || !gotOrig.Available || !gotOrig.Truncated {
		t.Fatalf("CaptureOriginals: got=%+v omitted=%v", gotOrig, omittedOrig)
	}
	if gotOrig.TotalBytes != uint64(len(raw)) || !gotOrig.TotalBytesKnown {
		t.Fatalf("CaptureOriginals total bytes: %+v", gotOrig)
	}
	if uint64(len(gotOrig.Body)) > limit || !utf8.Valid(gotOrig.Body) {
		t.Fatalf("CaptureOriginals invalid/oversize UTF-8 body len=%d limit=%d valid=%v", len(gotOrig.Body), limit, utf8.Valid(gotOrig.Body))
	}
	if len(gotOrig.Body) != idx {
		t.Fatalf("expected rune-boundary trim to %d, got %d (%q)", idx, len(gotOrig.Body), gotOrig.Body)
	}

	// CaptureRedacted: must NOT call check on a truncated prefix and must withhold the body.
	redPolicy := CapturePolicy{Mode: CaptureRedacted, MaxBodyBytes: limit}
	redStage := newStage(redPolicy)
	redStage.addRequest(Claude, raw)
	if !redStage.truncated() {
		t.Fatal("expected truncated() == true for CaptureRedacted")
	}
	checked := false
	gotRed, omittedRed := redStage.captured(redPolicy, func([]byte) bool {
		checked = true
		return true
	})
	if checked {
		t.Fatal("CaptureRedacted must not run private-copy check on a truncated prefix")
	}
	if !omittedRed || gotRed.Available || gotRed.Body != nil {
		t.Fatalf("CaptureRedacted must omit expanded-past-limit body: got=%+v omitted=%v", gotRed, omittedRed)
	}
	if gotRed.TotalBytes != uint64(len(raw)) || !gotRed.TotalBytesKnown {
		t.Fatalf("CaptureRedacted total bytes: %+v", gotRed)
	}

	// Exact fit (limit == len(redacted)): not truncated; CaptureRedacted checks and keeps clean body.
	exactPolicy := CapturePolicy{Mode: CaptureRedacted, MaxBodyBytes: uint64(len(redacted))}
	exactStage := newStage(exactPolicy)
	exactStage.addRequest(Claude, raw)
	if exactStage.truncated() {
		t.Fatal("exact-fit redacted body must not be marked truncated")
	}
	gotExact, omittedExact := exactStage.captured(exactPolicy, func(b []byte) bool {
		checked = true
		return len(b) == len(redacted)
	})
	if !checked || omittedExact || !gotExact.Available || string(gotExact.Body) != string(redacted) {
		t.Fatalf("exact-fit CaptureRedacted failed: checked=%v omitted=%v got=%+v", checked, omittedExact, gotExact)
	}
}
