package guard

import (
	"maps"
	"sync"
)

// counters are secret-free operational counters for status and tests.
type counters struct {
	mu sync.Mutex
	m  map[string]uint64
}

func newCounters() *counters { return &counters{m: map[string]uint64{}} }

func (c *counters) inc(name string) { c.add(name, 1) }

func (c *counters) add(name string, n uint64) {
	c.mu.Lock()
	c.m[name] += n
	c.mu.Unlock()
}

// peak raises a gauge to v if v is larger.
func (c *counters) peak(name string, v uint64) {
	c.mu.Lock()
	c.m[name] = max(c.m[name], v)
	c.mu.Unlock()
}

func (c *counters) get(name string) uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m[name]
}

func (c *counters) snapshot() map[string]uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.m)
}
