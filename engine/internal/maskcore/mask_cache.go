package maskcore

import (
	"container/list"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"hash"
	"sync"
	"time"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// CacheLimits bounds the cache: its retained bytes, its record count and how
// long a record lives after publication.
type CacheLimits struct {
	MaxBytes   int
	MaxEntries int
	TTL        time.Duration
}

// Cache keeps masked fragments and field scans across requests of one
// process. One store owns both kinds of records, including staged records and
// entries still pinned by active requests after expiry. Insertion order
// defines expiry.
type Cache struct {
	mu           sync.Mutex
	entries      map[[32]byte]*cachedRecord
	fifo         list.List
	bytes, count int
	limits       CacheLimits
	now          func() time.Time
	timer        *time.Timer
	pepper       [32]byte
	closed       bool
}
type cachedRecord struct {
	id      [32]byte
	value   any
	size    int
	expiry  time.Time
	element *list.Element
	readers int
}

// Accounts for one active request's key and pointer to an immutable record.
const cachePinBytes = 96

type cacheBatch struct {
	staged      map[[32]byte]*cachedRecord
	pins        map[[32]byte]*cachedRecord
	fieldHasher hash.Hash
	use         CacheUse
}

// CacheUse counts the cache lookups of one turn, the hits among them and the
// time spent looking up, replaying and staging records.
type CacheUse struct {
	Lookups, Hits int
	Elapsed       time.Duration
}

// CacheUse reports the lookups of the current Mask. Read it before
// PublishCache or DiscardCache, which end the batch.
func (t *Turn) CacheUse() CacheUse {
	if t.pending == nil {
		return CacheUse{}
	}
	return t.pending.use
}

// NewCache returns an empty cache; now is its clock.
func NewCache(l CacheLimits, now func() time.Time) *Cache {
	c := &Cache{limits: l, now: now, entries: make(map[[32]byte]*cachedRecord)}
	rand.Read(c.pepper[:])
	return c
}
func (c *Cache) hasher(key domain.SessionKey, revision string, format domain.WireFormat, selector string) hash.Hash {
	h := hmac.New(sha256.New, c.pepper[:])
	project := key.Reveal()
	h.Write(project[:])
	h.Write([]byte(revision))
	h.Write([]byte{0})
	h.Write([]byte(format))
	h.Write([]byte{0})
	h.Write([]byte(selector))
	return hmac.New(sha256.New, h.Sum(nil))
}

func (c *Cache) free(r *cachedRecord) {
	c.bytes -= r.size
	c.count--
}
func (c *Cache) unlink(r *cachedRecord) {
	delete(c.entries, r.id)
	c.fifo.Remove(r.element)
	r.element = nil
	if r.readers == 0 {
		c.free(r)
	}
}
func (c *Cache) expire(now time.Time) {
	for c.fifo.Front() != nil {
		r := c.fifo.Front().Value.(*cachedRecord)
		if now.Before(r.expiry) {
			break
		}
		c.unlink(r)
	}
}

// Only one scheduled sweep, even when thousands of records are published.
func (c *Cache) schedule() {
	if c.closed || c.timer != nil || c.fifo.Front() == nil {
		return
	}
	delay := c.fifo.Front().Value.(*cachedRecord).expiry.Sub(c.now())
	c.timer = time.AfterFunc(delay, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.timer = nil
		c.expire(c.now())
		c.schedule()
	})
}

// Close drops every record and stops the expiry timer. Later turns neither
// publish into the cache nor read from it.
func (c *Cache) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.timer != nil {
		c.timer.Stop()
	}
	for c.fifo.Front() != nil {
		c.unlink(c.fifo.Front().Value.(*cachedRecord))
	}
}
func (t *Turn) batch() *cacheBatch {
	if t.pending == nil {
		t.pending = &cacheBatch{staged: make(map[[32]byte]*cachedRecord), pins: make(map[[32]byte]*cachedRecord)}
	}
	return t.pending
}
func (t *Turn) cached(id [32]byte) any {
	b := t.batch()
	start := time.Now()
	v := t.lookup(b, id)
	b.use.Lookups++
	if v != nil {
		b.use.Hits++
	}
	b.use.Elapsed += time.Since(start)
	return v
}

func (t *Turn) lookup(b *cacheBatch, id [32]byte) any {
	if r := b.staged[id]; r != nil {
		return r.value
	}
	if r := b.pins[id]; r != nil {
		return r.value
	}
	c := t.Cache
	c.mu.Lock()
	defer c.mu.Unlock()
	r := c.entries[id]
	if r == nil {
		return nil
	}
	if !c.now().Before(r.expiry) {
		c.unlink(r)
		return nil
	}
	// The record reservation includes its first reader. Other active turns
	// need a separate key in their pin map until they release the record.
	if r.readers > 0 {
		if cachePinBytes > c.limits.MaxBytes-c.bytes {
			return nil
		}
		c.bytes += cachePinBytes
	}
	r.readers++
	b.pins[id] = r
	return r.value
}
func (t *Turn) retain(id [32]byte, value any, bytes int) bool {
	c := t.Cache
	// Includes record, cache key, FIFO node and the two map entries.
	const overhead = 256
	if bytes < 0 || bytes > c.limits.MaxBytes-overhead {
		return false
	}
	size := bytes + overhead
	b := t.batch()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || b.staged[id] != nil || c.entries[id] != nil {
		return false
	}
	for size > c.limits.MaxBytes-c.bytes || c.count >= c.limits.MaxEntries {
		front := c.fifo.Front()
		if front == nil {
			return false
		}
		old := front.Value.(*cachedRecord)
		if old.readers > 0 {
			return false
		}
		c.unlink(old)
	}
	r := &cachedRecord{id: id, value: value, size: size}
	c.count++
	c.bytes += size
	b.staged[id] = r
	return true
}
func (t *Turn) finishCache(publish bool) {
	b := t.pending
	if b == nil {
		return
	}
	t.pending = nil
	c := t.Cache
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for _, r := range b.pins {
		if r.readers > 1 {
			c.bytes -= cachePinBytes
		}
		r.readers--
		if r.element == nil && r.readers == 0 {
			c.free(r)
		}
	}
	for id, r := range b.staged {
		if !publish || c.closed || c.entries[id] != nil {
			c.free(r)
			continue
		}
		r.expiry = now.Add(c.limits.TTL)
		r.element = c.fifo.PushBack(r)
		c.entries[id] = r
	}
	c.schedule()
}
func (t *Turn) PublishCache() { t.finishCache(true) }
func (t *Turn) DiscardCache() { t.finishCache(false) }
