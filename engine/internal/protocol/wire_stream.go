package protocol

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/payload"
	"github.com/andreeyka/llm-guard/engine/internal/placeholder"
)

type heldFrame struct {
	num     int
	sources map[int]*streamHit
	raw     []byte
	event   *sseJSONEvent
	edits   []domain.BodyEdit
}
type streamHit struct {
	hit     domain.Occurrence
	through int
}

func (f *heldFrame) record(e domain.BodyEdit, h *streamHit) {
	if f.sources == nil {
		f.sources = make(map[int]*streamHit)
	}
	f.sources[e.Start] = h
	f.edits = append(f.edits, e)
}

type wirePiece struct {
	frame *heldFrame
	node  *jsonString
}

// A lane holds only the frames needed to restore a split token or JSON object.
type wireLane struct {
	pieces       []wirePiece
	suffix       string
	before, tail string
	json, closed bool
}

// One small frame can repeat a token whose original is much larger. Charge
// restored bytes before JSON escaping and release the budget after each batch.
type boundedResolver struct {
	source    payload.Resolver
	remaining int
}

func (r *boundedResolver) Resolve(ctx context.Context, token domain.Placeholder) (domain.SecretText, bool, error) {
	value, ok, err := r.source.Resolve(ctx, token)
	if err == nil && ok {
		size := len(value.Reveal())
		if size > r.remaining {
			return domain.SecretText{}, false, ErrSSEFrameTooLarge
		}
		r.remaining -= size
	}
	return value, ok, err
}
func (r *boundedResolver) PairOrigin(token domain.Placeholder) (domain.RuleID, domain.EntityType, *domain.Origin) {
	if source, ok := r.source.(pairSource); ok {
		return source.PairOrigin(token)
	}
	return "", "", nil
}

// WireStream restores a response stream. It is driven either as an
// io.Reader over an upstream source (NewWireStream) or by pushing chunks
// (NewPushStream with Feed, End and Take). Output is a sequence of chunks,
// each one or more complete wire frames, or exact upstream bytes after a
// rollback to pass-through.
type WireStream struct {
	ctx                     context.Context
	src                     io.Reader
	format                  domain.WireFormat
	resolver                *boundedResolver
	aliases                 *payload.AliasMatcher
	tails                   map[string]string
	limit, maxFrames        int
	framer                  *sseFramer
	buf                     []byte
	out                     [][]byte
	raw                     [][]byte // upstream bytes of each out chunk
	head                    []byte
	queue                   []*heldFrame
	lanes                   map[string]*wireLane
	groups                  []*wireLane
	size                    int
	terminal, failed, first bool
	jsonOutput, bare        bool
	id                      string
	end, cause              error
	frameCount, srcBytes    int
	outBytes, readBytes     int
	hits                    []*streamHit
	metadataBytes           int
	truncated               bool
}

// StreamOptions bounds a pushed stream. MaxPendingBytes bounds held frames,
// an unfinished SSE block and the restored bytes of one batch;
// MaxPendingFrames bounds held frames. A bare stream takes one complete JSON
// event per Feed, without SSE framing. JSONOutput restores structured
// Responses output inside JSON string values.
type StreamOptions struct {
	MaxPendingBytes, MaxPendingFrames int
	Bare, JSONOutput                  bool
}

// maxHeldFrames bounds the frames held while a placeholder may still span
// them; past it the stream falls back to pass-through.
const maxHeldFrames = 8192

func NewWireStream(ctx context.Context, src io.Reader, format domain.WireFormat, resolver payload.Resolver, limit int) *WireStream {
	s := NewPushStream(ctx, format, resolver, StreamOptions{MaxPendingBytes: limit, MaxPendingFrames: maxHeldFrames})
	s.src = src
	s.buf = make([]byte, min(16384, limit+1))
	return s
}

// NewResponsesJSONStream restores structured output within JSON string values.
func NewResponsesJSONStream(ctx context.Context, src io.Reader, resolver payload.Resolver, limit int) *WireStream {
	stream := NewWireStream(ctx, src, domain.WireFormatOpenAIResponses, resolver, limit)
	stream.jsonOutput = true
	return stream
}

// NewPushStream returns a stream without a source: the caller feeds it.
func NewPushStream(ctx context.Context, format domain.WireFormat, resolver payload.Resolver, o StreamOptions) *WireStream {
	framer, _ := newSSEFramer(o.MaxPendingBytes)
	return &WireStream{ctx: ctx, format: format, resolver: &boundedResolver{source: resolver, remaining: o.MaxPendingBytes},
		limit: o.MaxPendingBytes, maxFrames: o.MaxPendingFrames, framer: framer, lanes: make(map[string]*wireLane),
		aliases: payload.ResolverAliases(resolver), tails: make(map[string]string), first: true, bare: o.Bare, jsonOutput: o.JSONOutput}
}

// ConfirmedThrough returns only replacements whose complete frames reached
// the supplied downstream byte boundary, including every split fragment.
func (s *WireStream) ConfirmedThrough(written int) []domain.Occurrence {
	var hits []domain.Occurrence
	for _, h := range s.hits {
		if h.through <= written {
			hits = append(hits, h.hit)
		}
	}
	return hits
}
func (s *WireStream) ConfirmedOccurrences() []domain.Occurrence {
	return s.ConfirmedThrough(s.readBytes)
}

// Restored returns every restoration the stream emitted, delivered or not.
func (s *WireStream) Restored() []domain.Occurrence {
	return s.ConfirmedThrough(math.MaxInt)
}

// Truncated reports restorations left out of the bounded metadata.
func (s *WireStream) Truncated() bool { return s.truncated }

func (s *WireStream) Incomplete() bool {
	return s.failed || s.truncated || !s.terminal || s.end != io.EOF
}

func (s *WireStream) CompletedID() string {
	if s.failed || !s.terminal || s.end != io.EOF {
		return ""
	}
	return s.id
}

// PassThrough reports a rollback: every later byte is upstream input as is.
func (s *WireStream) PassThrough() bool { return s.failed }

// Cause is the reason of the rollback to pass-through, or nil.
func (s *WireStream) Cause() error { return s.cause }

// Terminal reports that the provider's terminal event arrived.
func (s *WireStream) Terminal() bool { return s.terminal }

// Frames is the number of wire frames parsed so far.
func (s *WireStream) Frames() int { return s.frameCount }

// Pending returns the bytes and frames held for restoration, an unfinished
// SSE block included.
func (s *WireStream) Pending() (bytes, frames int) {
	return s.size + len(s.framer.pending), len(s.queue)
}

func (s *WireStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(s.head) == 0 && len(s.out) == 0 {
		if s.end != nil {
			return 0, s.end
		}
		if s.failed {
			return s.src.Read(p)
		}
		n, err := s.src.Read(s.buf)
		if n > 0 {
			s.consume(s.buf[:n])
		}
		if err != nil {
			s.close(err)
		}
	}
	if len(s.head) == 0 {
		s.head, s.out, s.raw = s.out[0], s.out[1:], s.raw[1:]
	}
	n := copy(p, s.head)
	s.head = s.head[n:]
	s.readBytes += n
	return n, nil
}

// Feed consumes one pushed chunk: arbitrary raw SSE bytes, or one complete
// JSON event of a bare stream. After a rollback the chunk passes as is.
func (s *WireStream) Feed(ctx context.Context, raw []byte) {
	s.ctx = ctx
	if s.end != nil || len(raw) == 0 {
		return
	}
	switch {
	case s.failed:
		s.emit(bytes.Clone(raw))
	case s.bare:
		s.frames([]sseFrame{{Bytes: bytes.Clone(raw)}})
	default:
		s.consume(raw)
	}
}

// End marks the end of upstream input: io.EOF for a clean end, any other
// error for a broken one. A broken stream, or a clean one that still holds
// an unfinished frame, marker or JSON value, rolls back to its exact
// retained bytes.
func (s *WireStream) End(ctx context.Context, err error) {
	s.ctx = ctx
	if s.end == nil {
		s.close(err)
	}
}

// Take returns the output produced since the last call; the caller owns it.
func (s *WireStream) Take() [][]byte {
	out := s.out
	s.out, s.raw = nil, nil
	for _, b := range out {
		s.readBytes += len(b)
	}
	return out
}

var errIncompleteMarker = errors.New("stream ends inside a marker or JSON value")

func (s *WireStream) close(err error) {
	s.end = err
	if s.failed {
		return
	}
	if err != io.EOF {
		s.fail(err)
		s.emit(s.framer.takePending())
		return
	}
	if !s.bare {
		frames, e := s.framer.Finish(s.ctx, nil)
		if e != nil {
			s.fail(e)
			s.emit(s.framer.takePending())
			return
		}
		s.frames(frames)
	}
	if s.failed {
		return
	}
	if s.pendingMarker() {
		s.fail(errIncompleteMarker)
		return
	}
	s.flushOrFail()
}

// pendingMarker reports a lane still waiting for the rest of a marker or of
// a JSON value.
func (s *WireStream) pendingMarker() bool {
	for _, lane := range s.lanes {
		if !lane.closed && (lane.suffix != "" || lane.json) {
			return true
		}
	}
	return false
}

func (s *WireStream) flushOrFail() {
	if e := s.flush(); e != nil {
		s.fail(e)
	}
}

// emit queues upstream bytes that pass unchanged.
func (s *WireStream) emit(b []byte) {
	if len(b) > 0 {
		s.out = append(s.out, b)
		s.raw = append(s.raw, b)
	}
}

func (s *WireStream) consume(raw []byte) {
	frames, e := s.framer.Feed(s.ctx, raw, nil)
	if e != nil {
		s.fail(e)
		s.emit(s.framer.takePending())
		s.emit(bytes.Clone(raw))
		return
	}
	s.frames(frames)
	if s.failed {
		s.emit(s.framer.takePending())
	}
}

func (s *WireStream) frames(frames []sseFrame) {
	untyped := s.format == domain.WireFormatOpenAIChat || s.format == domain.WireFormatGemini
	for _, frame := range frames {
		if s.failed {
			s.emit(frame.Bytes)
			continue
		}
		s.frameCount++
		held := &heldFrame{raw: frame.Bytes, num: s.frameCount}
		s.queue = append(s.queue, held)
		s.size += len(frame.Bytes)
		if s.size > s.limit || len(s.queue) > s.maxFrames {
			s.fail(ErrSSEFrameTooLarge)
			continue
		}
		var ev *sseJSONEvent
		var err error
		if s.bare {
			ev, err = parseBareEvent(frame.Bytes, untyped)
		} else {
			ev, err = parseWireEvent(frame.Bytes, s.first, true, untyped)
		}
		s.first = false
		if err != nil {
			s.fail(err)
			continue
		}
		held.event = ev
		if ev != nil {
			if err = s.inspect(held); err != nil {
				s.fail(err)
				continue
			}
		}
		if !s.pendingMarker() {
			s.flushOrFail()
		}
	}
}

// fail rolls back to pass-through: held frames leave as upstream sent them.
// Output not yet handed to the caller (by Take or Read) reverts to its
// upstream bytes too, so pass-through never starts with restored text, and
// restorations in reverted output are forgotten: they were never delivered.
func (s *WireStream) fail(cause error) {
	if s.cause == nil {
		s.cause = cause
	}
	copy(s.out, s.raw)
	delivered := s.readBytes + len(s.head)
	kept := s.hits[:0]
	for _, h := range s.hits {
		if h.through <= delivered {
			kept = append(kept, h)
		}
	}
	clear(s.hits[len(kept):])
	s.hits = kept
	for _, f := range s.queue {
		s.emit(f.raw)
	}
	s.queue = nil
	s.size = 0
	s.lanes = nil
	s.groups = nil
	s.failed = true
}
func (s *WireStream) flush() error {
	for _, lane := range s.groups {
		if e := s.restore(lane); e != nil {
			return e
		}
	}
	var batch, raws [][]byte
	batchLen := 0
	srcOffset := s.srcBytes
	var observed []*streamHit
	for _, f := range s.queue {
		outOffset := s.outBytes + batchLen
		b := f.raw
		if len(f.edits) > 0 {
			sort.Slice(f.edits, func(i, j int) bool { return f.edits[i].Start < f.edits[j].Start })
			mapped := make([]domain.BodyEdit, 0, len(f.edits))
			shift := 0
			for _, edit := range f.edits {
				e, err := f.event.wireEdit(edit)
				if err != nil {
					return err
				}
				mapped = append(mapped, e)
				h := f.sources[edit.Start]
				src := span(srcOffset+e.Start, srcOffset+e.End)
				if len(h.hit.SourceParts) == 0 {
					h.hit.Source = src
					start := outOffset + e.Start + shift
					h.hit.Result = span(start, start+len(e.Replacement))
					observed = append(observed, h)
				}
				h.hit.SourceParts = append(h.hit.SourceParts, src)
				if len(h.hit.Frames) == 0 || h.hit.Frames[len(h.hit.Frames)-1] != f.num {
					h.hit.Frames = append(h.hit.Frames, f.num)
				}
				shift += len(e.Replacement) - (e.End - e.Start)
			}
			if len(b)+shift > s.limit-batchLen {
				return ErrSSEFrameTooLarge
			}
			var err error
			b, err = ApplyBodyEdits(b, mapped)
			if err != nil {
				return err
			}
			for _, h := range f.sources {
				h.through = outOffset + len(b)
			}
		}
		srcOffset += len(f.raw)
		batch = append(batch, b)
		raws = append(raws, f.raw)
		batchLen += len(b)
	}
	for _, h := range observed {
		size := len(h.hit.Path) + len(h.hit.Original.Reveal()) + len(h.hit.SourceParts)*32 + 128
		if size > min(s.limit, 128<<10)-s.metadataBytes || len(s.hits) >= 512 {
			s.truncated = true
			continue
		}
		// The token may be a substring of a multi-megabyte joined lane.
		h.hit.Replacement = domain.Placeholder(strings.Clone(string(h.hit.Replacement)))
		h.hit.ID = "r" + strconv.Itoa(len(s.hits)+1)
		s.metadataBytes += size
		s.hits = append(s.hits, h)
	}
	s.srcBytes = srcOffset
	s.outBytes += batchLen
	s.out = append(s.out, batch...)
	s.raw = append(s.raw, raws...)
	s.queue = nil
	s.groups = nil
	for key, l := range s.lanes {
		if l.closed || l.tail == "" {
			delete(s.tails, key)
		} else {
			s.tails[key] = strings.Clone(l.tail)
		}
	}
	clear(s.lanes)
	s.size = 0
	s.resolver.remaining = s.limit
	return nil
}
func (s *WireStream) add(key string, f *heldFrame, value any, json bool) error {
	node, ok := value.(*jsonString)
	if !ok {
		return nil
	}
	l := s.lanes[key]
	if l == nil || l.closed {
		if len(s.groups) >= MaxTextStreamChannels {
			return ErrSSEFrameTooLarge
		}
		before := s.tails[key]
		delete(s.tails, key)
		if len(s.tails)+len(s.lanes) >= MaxTextStreamChannels {
			return ErrSSEFrameTooLarge
		}
		l = &wireLane{json: json, before: before, tail: before}
		s.lanes[key] = l
		s.groups = append(s.groups, l)
	}
	l.pieces = append(l.pieces, wirePiece{f, node})
	if !json {
		text := l.suffix + node.value
		start := int(placeholder.IncompleteOwnSuffix(text))
		if s.aliases != nil {
			start = min(start, s.aliases.PendingStart(text))
			l.tail = payload.StreamAliasTail(l.tail, node.value)
		}
		l.suffix = text[start:]
	}
	return nil
}
func (s *WireStream) closeLanes(prefix string) {
	for key := range s.tails {
		if strings.HasPrefix(key, prefix) {
			delete(s.tails, key)
		}
	}
	for k, l := range s.lanes {
		if strings.HasPrefix(k, prefix) {
			l.closed = true
		}
	}
}
func (s *WireStream) restore(l *wireLane) error {
	var joined strings.Builder
	for _, p := range l.pieces {
		joined.WriteString(p.node.value)
	}
	text := joined.String()
	var edits []domain.BodyEdit
	var hits []streamHit
	var err error
	if l.json {
		if !l.closed {
			return errors.New("unfinished JSON in stream")
		}
		object, e := parseJSONObjectText(text)
		if e != nil {
			return e
		}
		r := responseRestorer{ctx: s.ctx, resolver: s.resolver, aliases: s.aliases}
		if e = r.argumentValues(object); e != nil {
			return e
		}
		// Keep edits and hits aligned in wire order: the piece loop below
		// consumes edits in ascending Start order.
		order := make([]int, len(r.edits))
		for i := range order {
			order[i] = i
		}
		sort.SliceStable(order, func(i, j int) bool {
			return r.edits[order[i]].Start < r.edits[order[j]].Start
		})
		edits = make([]domain.BodyEdit, len(order))
		hits = make([]streamHit, len(order))
		for i, source := range order {
			edits[i] = r.edits[source]
			hits[i] = streamHit{hit: r.hits[source]}
		}
	} else {
		edits, err = payload.RestoreEditsWithAliases(s.ctx, s.resolver, text, l.before, s.aliases)
		if err != nil {
			return err
		}
	}
	if !l.json {
		for _, e := range edits {
			hits = append(hits, streamHit{hit: restoration(s.resolver, text, "", e)})
		}
	}
	offset, i := 0, 0
	for _, p := range l.pieces {
		next := offset + len(p.node.value)
		var local []domain.BodyEdit
		var owners []*streamHit
		for i < len(edits) && edits[i].Start < next {
			e := edits[i]
			if e.End <= offset {
				i++
				continue
			}
			replacement := ""
			if e.Start >= offset {
				replacement = e.Replacement
				hits[i].hit.Path = p.node.location.pointer() + hits[i].hit.Path
			}
			owners = append(owners, &hits[i])
			local = append(local, domain.BodyEdit{Start: max(offset, e.Start) - offset, End: min(next, e.End) - offset, Replacement: replacement})
			if e.End > next {
				break
			}
			i++
		}
		mapped, e := p.node.project(local)
		if e != nil {
			return e
		}
		for i, e := range mapped {
			p.frame.record(e, owners[i])
		}
		offset = next
	}
	return nil
}
func idx(o *jsonObject, key string) (string, error) {
	v, ok := nonnegativeJSONIndex(o.field(key))
	if !ok {
		return "", errors.New("missing or invalid stream channel index")
	}
	return v, nil
}
