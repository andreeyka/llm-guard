package guard

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"

	"github.com/andreeyka/llm-guard/engine"
)

// eventHub is the engine EventSink of the plugin. It fans every event out to
// the attached sinks (the console journal of S8/S13 attaches here through
// Plugin.AddEventSink) and keeps secret-free tallies for the status page.
//
// Ordinary sinks get events through a bounded queue each: Emit never blocks
// the data path and a full queue drops the event with a visible counter
// (contract "События": ordinary sinks are bounded async). With
// failure.audit_required the hub delivers synchronously and returns the
// first sink error, which the engine turns into a refusal.
type eventHub struct {
	mu    sync.RWMutex
	sinks []*queuedSink
	sync  atomic.Bool // audit_required: deliver synchronously

	emitted, findings atomic.Uint64
	byKind            sync.Map // kind → *atomic.Uint64
}

type queuedSink struct {
	name    string
	sink    engine.EventSink
	queue   chan engine.Event
	dropped atomic.Uint64
	failed  atomic.Uint64
}

var errNoAuditSink = errors.New("audit required but no event sink is attached")

func (h *eventHub) Emit(ctx context.Context, ev engine.Event) error {
	h.emitted.Add(1)
	h.findings.Add(ev.RequestFindings + ev.ObservedFindings + ev.ResponseFindings)
	c, _ := h.byKind.LoadOrStore(ev.Kind, new(atomic.Uint64))
	c.(*atomic.Uint64).Add(1)

	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.sync.Load() {
		if len(h.sinks) == 0 {
			return errNoAuditSink
		}
		for _, s := range h.sinks {
			if err := safeEmit(ctx, s, ev); err != nil {
				return err
			}
		}
		return nil
	}
	for _, s := range h.sinks {
		select {
		case s.queue <- ev:
		default:
			s.dropped.Add(1)
		}
	}
	return nil
}

func safeEmit(ctx context.Context, s *queuedSink, ev engine.Event) (err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("event sink panic")
		}
	}()
	if err = s.sink.Emit(ctx, ev); err != nil {
		s.failed.Add(1)
	}
	return err
}

// add attaches a sink with its own bounded queue and delivery goroutine.
func (h *eventHub) add(name string, sink engine.EventSink, queue int) {
	s := &queuedSink{name: name, sink: sink, queue: make(chan engine.Event, max(queue, 1))}
	h.mu.Lock()
	h.sinks = append(h.sinks, s)
	h.mu.Unlock()
	go func() {
		for ev := range s.queue {
			_ = safeEmit(context.Background(), s, ev)
		}
	}()
}

// EventStats is the secret-free event summary of the status page.
type EventStats struct {
	Emitted  uint64               `json:"emitted"`
	Findings uint64               `json:"findings"`
	ByKind   map[string]uint64    `json:"by_kind,omitempty"`
	Sinks    map[string]SinkStats `json:"sinks,omitempty"`
}

// SinkStats counts drops and failures of one attached sink.
type SinkStats struct {
	Queued  int    `json:"queued"`
	Dropped uint64 `json:"dropped"`
	Failed  uint64 `json:"failed"`
}

func (h *eventHub) stats() EventStats {
	out := EventStats{Emitted: h.emitted.Load(), Findings: h.findings.Load(), ByKind: map[string]uint64{}, Sinks: map[string]SinkStats{}}
	h.byKind.Range(func(k, v any) bool {
		out.ByKind[k.(string)] = v.(*atomic.Uint64).Load()
		return true
	})
	h.mu.RLock()
	for _, s := range h.sinks {
		out.Sinks[s.name] = SinkStats{Queued: len(s.queue), Dropped: s.dropped.Load(), Failed: s.failed.Load()}
	}
	h.mu.RUnlock()
	return out
}
