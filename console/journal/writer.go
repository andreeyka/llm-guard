package journal

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// BodyLimit is the stored size limit in bytes of each body capture, and
// the budget shared by the paths, originals and replacements of a record's
// hits.
const BodyLimit = 128 << 10

// HitLimit is the maximum number of hits stored per record.
const HitLimit = 512

// Writer applies the capture policy and size limits to records and stores
// them, asynchronously through a bounded queue or synchronously with
// [Writer.RecordDurable]. It also prunes and rewraps the store periodically.
type Writer struct {
	store     *Store
	originals bool
	bodies    bool
	queue     chan Record
	mu        sync.RWMutex
	closed    bool
	dropped   atomic.Uint64
	done      chan struct{}
	err       error
}

// NewWriter persists records asynchronously. Without originals only masked
// copies are kept; without bodies only metadata and placeholders remain.
func NewWriter(s *Store, originals, bodies bool) *Writer {
	w := &Writer{store: s, originals: originals, bodies: bodies, queue: make(chan Record, 32), done: make(chan struct{})}
	go w.run()
	return w
}
func (w *Writer) run() {
	defer close(w.done)
	tick := time.NewTicker(min(time.Minute, w.store.ttl))
	defer tick.Stop()
	for {
		select {
		case r, ok := <-w.queue:
			if !ok {
				return
			}
			if e := w.store.Put(context.Background(), r); e != nil {
				w.err = e
				w.dropped.Add(1)
			}
		case <-tick.C:
			if e := errors.Join(w.store.Prune(context.Background()), w.store.Rewrap(context.Background())); e != nil {
				w.store.reportMaintenance(e)
				w.err = e
			}
		}
	}
}

// Dropped returns the number of records lost because the queue was full,
// the writer was closed or storing failed.
func (w *Writer) Dropped() uint64 { return w.dropped.Load() }

// SetCapture updates the privacy policy applied to records prepared from now on.
func (w *Writer) SetCapture(originals, bodies bool) {
	w.mu.Lock()
	w.originals, w.bodies = originals, bodies
	w.mu.Unlock()
}

// Close stops accepting records, waits until the queued ones are stored and
// returns the last storage or maintenance error.
func (w *Writer) Close() error {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.queue)
	}
	w.mu.Unlock()
	<-w.done
	return w.err
}

// LimitedBody returns s as an available body truncated to BodyLimit bytes at
// a rune boundary.
func LimitedBody(s string) Body {
	end := min(len(s), BodyLimit)
	for end > 0 && end < len(s) && !utf8.RuneStart(s[end]) {
		end--
	}
	return Body{Text: strings.Clone(s[:end]), Available: true, Truncated: end < len(s)}
}
func limitBody(b Body) Body {
	if len(b.Text) <= BodyLimit {
		b.Text = strings.Clone(b.Text)
		return b
	}
	out := LimitedBody(b.Text)
	out.TotalBytes = b.TotalBytes
	return out
}

// omitted keeps only the measured size of a body the policy does not store.
func omitted(b Body) Body { return Body{TotalBytes: b.TotalBytes} }

// TryRecord takes ownership of r. Capture and queue limits bound pending memory.
// A saturated or stopped writer never prevents the exchange from finishing.
func (w *Writer) TryRecord(r Record) bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed || len(w.queue) == cap(w.queue) {
		w.dropped.Add(1)
		return false
	}
	r = w.prepare(r)
	select {
	case w.queue <- r:
		return true
	default:
		w.dropped.Add(1)
		return false
	}
}

// ErrClosed reports a durable record on a closed writer.
var ErrClosed = errors.New("journal: writer closed")

// RecordDurable stores r synchronously: it returns nil only after the
// record's transaction committed (fully synced when the store is durable,
// see Store.SetDurable). It is the audit path: the caller bounds it with ctx
// and its own concurrency limit, and refuses the exchange on error.
func (w *Writer) RecordDurable(ctx context.Context, r Record) error {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed {
		return ErrClosed
	}
	return w.store.Put(ctx, w.prepare(r))
}

// prepare applies the privacy and size limits of this writer to a record.
func (w *Writer) prepare(r Record) Record {
	if !w.originals {
		r.OriginalsOmitted = true
		r.OriginalRequest, r.ReceivedResponse, r.ClientResponse = omitted(r.OriginalRequest), omitted(r.ReceivedResponse), omitted(r.ClientResponse)
		if r.Status != "masked" && r.Status != "redacted" && r.Status != "clean" {
			r.SentRequest = omitted(r.SentRequest)
		}
		r.Path = "" // A custom URL can contain credentials or user-defined path segments.
	}
	if !w.bodies {
		r.BodiesOmitted = true
		r.OriginalRequest, r.SentRequest, r.ReceivedResponse, r.ClientResponse = omitted(r.OriginalRequest), omitted(r.SentRequest), omitted(r.ReceivedResponse), omitted(r.ClientResponse)
	}
	r.OriginalRequest = limitBody(r.OriginalRequest)
	r.SentRequest = limitBody(r.SentRequest)
	r.ReceivedResponse = limitBody(r.ReceivedResponse)
	r.ClientResponse = limitBody(r.ClientResponse)
	if len(r.Hits) > HitLimit {
		r.Hits = r.Hits[:HitLimit]
		r.HitsTruncated = true
	}
	hits := make([]Hit, 0, len(r.Hits))
	budget := BodyLimit
	for _, h := range r.Hits {
		if !w.originals {
			h.Original = ""
			h.Path = ""
		}
		cost := len(h.Path) + len(h.Original) + len(h.Replacement) + len(h.SourceParts)*16 + len(h.Frames)*8
		if cost > budget {
			r.HitsTruncated = true
			break
		}
		budget -= cost
		// A short match may share storage with an entire decoded request.
		h.Path, h.Original, h.Replacement = strings.Clone(h.Path), strings.Clone(h.Original), strings.Clone(h.Replacement)
		h.Frames = slices.Clone(h.Frames)
		h.SourceParts = slices.Clone(h.SourceParts)
		hits = append(hits, h)
	}
	r.Hits = hits
	return r
}

// Fingerprinter keys finding values with this journal's salt.
func (w *Writer) Fingerprinter() Fingerprinter { return NewFingerprinter(w.store) }
