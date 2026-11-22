package protocol

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sort"
	"strings"

	"llm-guard/internal/domain"
	"llm-guard/internal/payload"
	"llm-guard/internal/placeholder"
)

type heldFrame struct {
	raw   []byte
	event *sseJSONEvent
	edits []domain.BodyEdit
}
type wirePiece struct {
	frame *heldFrame
	node  *jsonString
}

// A lane holds only the frames needed to resolve a split token or tool input.
type wireLane struct {
	pieces       []wirePiece
	suffix       string
	tool, closed bool
}
type WireStream struct {
	ctx                     context.Context
	src                     io.Reader
	format                  domain.WireFormat
	resolver                payload.Resolver
	limit                   int
	framer                  *sseFramer
	buf                     []byte
	out                     bytes.Buffer
	queue                   []*heldFrame
	lanes                   map[string]*wireLane
	groups                  []*wireLane
	size                    int
	terminal, failed, first bool
	id                      string
	end                     error
}

func NewWireStream(ctx context.Context, src io.Reader, format domain.WireFormat, resolver payload.Resolver, limit int) *WireStream {
	framer, _ := newSSEFramer(limit)
	return &WireStream{ctx: ctx, src: src, format: format, resolver: resolver, limit: limit, framer: framer, lanes: make(map[string]*wireLane), first: true, buf: make([]byte, min(16384, limit+1))}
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
func (s *WireStream) frames(frames []sseFrame) {
	for _, frame := range frames {
		if s.failed {
			s.out.Write(frame.Bytes)
			continue
		}
		held := &heldFrame{raw: frame.Bytes}
		s.queue = append(s.queue, held)
		s.size += len(frame.Bytes)
		if s.size > s.limit || len(s.queue) > domain.DefaultMaxCandidates {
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
			if !lane.closed && (lane.suffix != "" || lane.tool) {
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
	for _, f := range s.queue {
		b := f.raw
		if len(f.edits) > 0 {
			var e error
			b, e = f.event.applyEdits(b, f.edits)
			if e != nil {
				return e
			}
		}
		batch.Write(b)
	}
	s.out.ReadFrom(&batch)
	s.queue = nil
	s.groups = nil
	clear(s.lanes)
	s.size = 0
	return nil
}
func (s *WireStream) add(key string, f *heldFrame, value any, tool bool) error {
	node, ok := value.(*jsonString)
	if !ok {
		return nil
	}
	l := s.lanes[key]
	if l == nil || l.closed {
		if len(s.groups) >= MaxTextStreamChannels {
			return ErrSSEFrameTooLarge
		}
		l = &wireLane{tool: tool}
		s.lanes[key] = l
		s.groups = append(s.groups, l)
	}
	l.pieces = append(l.pieces, wirePiece{f, node})
	if !tool {
		text := l.suffix + node.value
		l.suffix = text[placeholder.IncompleteOwnSuffix(text):]
	}
	return nil
}
func (s *WireStream) closeLanes(prefix string) {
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
	var err error
	if l.tool {
		if !l.closed {
			return nil
		}
		object, e := parseToolArguments(text)
		if e != nil {
			return e
		}
		r := responseRestorer{ctx: s.ctx, resolver: s.resolver}
		if e = r.argumentValues(object); e != nil {
			return e
		}
		edits = r.edits
		sort.Slice(edits, func(i, j int) bool { return edits[i].Start < edits[j].Start })
	} else {
		edits, err = payload.RestoreEdits(s.ctx, s.resolver, text)
		if err != nil {
			return err
		}
	}
	offset, i := 0, 0
	for _, p := range l.pieces {
		next := offset + len(p.node.value)
		var local []domain.BodyEdit
		for i < len(edits) && edits[i].Start < next {
			e := edits[i]
			if e.End <= offset {
				i++
				continue
			}
			replacement := ""
			if e.Start >= offset {
				replacement = e.Replacement
			}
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
		p.frame.edits = append(p.frame.edits, mapped...)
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
