package protocol

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/andreeyka/llm-guard/engine/domain"
	"github.com/andreeyka/llm-guard/engine/payload"
	"github.com/andreeyka/llm-guard/engine/placeholder"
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

type WireStream struct {
	ctx                                       context.Context
	src                                       io.Reader
	format                                    domain.WireFormat
	resolver                                  *boundedResolver
	aliases                                   *payload.AliasMatcher
	tails                                     map[string]string
	limit                                     int
	framer                                    *sseFramer
	buf                                       []byte
	out                                       bytes.Buffer
	queue                                     []*heldFrame
	lanes                                     map[string]*wireLane
	groups                                    []*wireLane
	size                                      int
	terminal, failed, first                   bool
	jsonOutput                                bool
	id                                        string
	end                                       error
	frameCount, srcBytes, outBytes, readBytes int
	hits                                      []*streamHit
	metadataBytes                             int
	truncated                                 bool
}

func NewWireStream(ctx context.Context, src io.Reader, format domain.WireFormat, resolver payload.Resolver, limit int) *WireStream {
	framer, _ := newSSEFramer(limit)
	return &WireStream{ctx: ctx, src: src, format: format, resolver: &boundedResolver{source: resolver, remaining: limit}, limit: limit, framer: framer, lanes: make(map[string]*wireLane), aliases: payload.ResolverAliases(resolver), tails: make(map[string]string), first: true, buf: make([]byte, min(16384, limit+1))}
}

// NewResponsesJSONStream restores structured output within JSON string values.
func NewResponsesJSONStream(ctx context.Context, src io.Reader, resolver payload.Resolver, limit int) *WireStream {
	stream := NewWireStream(ctx, src, domain.WireFormatOpenAIResponses, resolver, limit)
	stream.jsonOutput = true
	return stream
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
func (s *WireStream) Incomplete() bool {
	return s.failed || s.truncated || !s.terminal || s.end != io.EOF
}

func (s *WireStream) CompletedID() string {
	if s.failed || !s.terminal || s.end != io.EOF {
		return ""
	}
	return s.id
}
func (s *WireStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for s.out.Len() == 0 {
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
			s.end = err
			if !s.failed {
				frames, e := s.framer.Finish(s.ctx, nil)
				if e != nil || err != io.EOF {
					s.rollback()
					s.out.Write(s.framer.pending)
				} else {
					s.frames(frames)
					if !s.failed {
						if e := s.flush(); e != nil {
							s.rollback()
						}
					}
				}
			}
		}
	}
	n, _ := s.out.Read(p)
	s.readBytes += n
	return n, nil
}
func (s *WireStream) consume(raw []byte) {
	frames, e := s.framer.Feed(s.ctx, raw, nil)
	if e != nil {
		s.rollback()
		s.out.Write(s.framer.pending)
		s.out.Write(raw)
		return
	}
	s.frames(frames)
	if s.failed {
		s.out.Write(s.framer.pending)
	}
}

// maxHeldFrames bounds the frames held while a placeholder may still span
// them; past it the stream falls back to pass-through.
const maxHeldFrames = 8192

func (s *WireStream) frames(frames []sseFrame) {
	for _, frame := range frames {
		if s.failed {
			s.out.Write(frame.Bytes)
			continue
		}
		s.frameCount++
		held := &heldFrame{raw: frame.Bytes, num: s.frameCount}
		s.queue = append(s.queue, held)
		s.size += len(frame.Bytes)
		if s.size > s.limit || len(s.queue) > maxHeldFrames {
			s.rollback()
			continue
		}
		ev, err := parseWireEvent(frame.Bytes, s.first, true, s.format == domain.WireFormatOpenAIChat || s.format == domain.WireFormatGemini)
		s.first = false
		if err != nil {
			s.rollback()
			continue
		}
		held.event = ev
		if ev != nil {
			if err = s.inspect(held); err != nil {
				s.rollback()
				continue
			}
		}
		pending := false
		for _, lane := range s.lanes {
			if !lane.closed && (lane.suffix != "" || lane.json) {
				pending = true
				break
			}
		}
		if !pending {
			if e := s.flush(); e != nil {
				s.rollback()
			}
		}
	}
}
func (s *WireStream) rollback() {
	for _, f := range s.queue {
		s.out.Write(f.raw)
	}
	s.queue = nil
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
	var batch bytes.Buffer
	srcOffset := s.srcBytes
	var observed []*streamHit
	for _, f := range s.queue {
		outOffset := s.outBytes + batch.Len()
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
			if len(b)+shift > s.limit-s.out.Len()-batch.Len() {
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
		batch.Write(b)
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
	s.outBytes += batch.Len()
	s.out.ReadFrom(&batch)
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
		edits = r.edits
		for _, h := range r.hits {
			hits = append(hits, streamHit{hit: h})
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
