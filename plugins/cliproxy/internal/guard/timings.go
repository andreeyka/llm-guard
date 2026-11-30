package guard

import (
	"sync"
	"time"
)

// timings aggregates wall time per plugin operation (Begin, Mask, Verify,
// Restore, StartStream, stream lifetime) for the status page.
type timings struct {
	mu sync.Mutex
	m  map[string]*timing
}

type timing struct {
	count       uint64
	total, peak time.Duration
}

// TimingStats is one operation's summary in milliseconds.
type TimingStats struct {
	Count uint64  `json:"count"`
	AvgMS float64 `json:"avg_ms"`
	MaxMS float64 `json:"max_ms"`
}

func newTimings() *timings { return &timings{m: map[string]*timing{}} }

func (t *timings) observe(name string, d time.Duration) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	x := t.m[name]
	if x == nil {
		x = &timing{}
		t.m[name] = x
	}
	x.count++
	x.total += d
	x.peak = max(x.peak, d)
}

func (t *timings) snapshot() map[string]TimingStats {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string]TimingStats, len(t.m))
	for k, x := range t.m {
		out[k] = TimingStats{Count: x.count, AvgMS: ms(x.total) / float64(x.count), MaxMS: ms(x.peak)}
	}
	return out
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
