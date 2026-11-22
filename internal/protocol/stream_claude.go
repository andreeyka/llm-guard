package protocol

import (
	"context"
	"llm-guard/internal/domain"
	"llm-guard/internal/payload"

	"errors"
)

type claudeEventKind string

const (
	claudeMessageStart claudeEventKind = "message_start"
	claudeBlockStart   claudeEventKind = "content_block_start"
	claudeBlockDelta   claudeEventKind = "content_block_delta"
	claudeBlockStop    claudeEventKind = "content_block_stop"
	claudeMessageDelta claudeEventKind = "message_delta"
	claudeMessageStop  claudeEventKind = "message_stop"
	claudePing         claudeEventKind = "ping"
	claudeError        claudeEventKind = "error"
)

// Exact nonnegative JSON integer lexeme, never a float or array position.
type claudeBlockIndex string

type claudeBlockKind string

const (
	claudeTextBlock   claudeBlockKind = "text"
	claudeToolBlock   claudeBlockKind = "tool_use"
	claudeOpaqueBlock claudeBlockKind = "opaque"
)

type claudeDeltaKind string

const (
	claudeTextDelta  claudeDeltaKind = "text_delta"
	claudeInputDelta claudeDeltaKind = "input_json_delta"
)

type claudeToolID string

type claudeStreamBlock struct {
	kind         claudeBlockKind
	tail         tail
	toolID       claudeToolID
	arguments    string // immutable: a batch cannot mutate its owner's buffer
	hasArguments bool
	closed       bool
}

var (
	ErrClaudeChannelLimit = errors.New("Claude content block budget exceeded")
	ErrClaudeToolBudget   = errors.New("Claude tool stream byte budget exceeded")
)

// ClaudeStreamToolPolicy explicitly enables only the pinned translator's
// tool_use/input_json_delta forms in this pure processor, not runtime routing.
// MaxBodyBytes bounds each Feed input and each Feed/Finish output, and the
// aggregate retained argument + block-index + tool-ID bytes across ALL blocks.
// Closed tombstones retain their identity budget but release their arguments.
// The framer separately retains at most maxFrameBytes of incomplete wire; text
// tails and all block/tombstone counts remain bounded by maxBlocks.
// Names are validated and preserved on the wire, never retained or rewritten.
// All limits must be positive; no tool gets an independent byte allowance.
// The owner supplies each transport fragment once, sequentially. Anonymous
// repeated partial_json fragments have no replay identity on this protocol.
// Empty declared input:{} needs no delta; otherwise a complete strict JSON
// object is restored once, at content_block_stop, in a raw SSE delta before the
// unchanged stop. EOF/disconnect never invents a stop or publishes open buffers.
type ClaudeStreamToolPolicy struct {
	MaxBodyBytes int
}

// ClaudeStream is an ordered, pure text-delta transform for the named-event SSE
// emitted by the pinned v8.0.49 OpenAI-to-Claude translator. The Claude host
// code_handlers.go writes raw SSE bytes, unlike the Chat handler's data: writer.
// One instance belongs to one request/lease; call it sequentially, not from a
// reentrant framer callback. No hooks, routing, storage or lease lifecycle exist
// here. Discard the instance on disconnect, without writing from lifecycle code.
//
// NewClaudeStream restores only content_block_delta.delta.text in text_delta.
// Text blocks must start with the translator's empty {type:text,text:""} block.
// NewClaudeStreamWithTools explicitly enables the bounded tool policy below.
// Opaque blocks, including thinking and signatures, retain their exact bytes.
// Unrecognized named events, envelope metadata and SSE comments are preserved.
//
// Each distinct block index gets its own bounded tail and lifecycle record.
// maxBlocks caps their total count per request, including closed tombstones that
// prevent index reuse. No text/event history is retained. maxFrameBytes bounds
// the framer's incomplete wire block; completed output is owned by the caller.
// On error no output or framing/channel state is committed.
//
// An explicit content_block_stop flushes its block's incomplete literal suffix
// as a separate, standard "event: content_block_delta\ndata: <JSON>\n\n" frame
// BEFORE the unmodified stop frame. This requires the verified raw-SSE writer;
// it is not qualified for another host stage or a real downstream client yet.
// Finish resolves transport EOF only: it never fabricates a block stop.
type ClaudeStream struct {
	resolver payload.Resolver

	framer        *sseFramer
	maxBlocks     int
	channels      map[claudeBlockIndex]claudeStreamBlock
	seenFrame     bool
	terminal      bool
	pendingBytes  int // byte accounting only; all retained wire belongs to framer
	tools         *ClaudeStreamToolPolicy
	retainedBytes int // aggregate arguments and identities, including tombstones
}

func NewClaudeStream(resolver payload.Resolver, maxFrameBytes, maxBlocks int) (*ClaudeStream, error) {
	if maxBlocks <= 0 {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	framer, err := newSSEFramer(maxFrameBytes)
	if err != nil {
		return nil, claudeStreamFailure(err)
	}
	return &ClaudeStream{resolver: resolver, framer: framer, maxBlocks: maxBlocks,
		channels: make(map[claudeBlockIndex]claudeStreamBlock)}, nil
}

func NewClaudeStreamWithTools(resolver payload.Resolver, maxFrameBytes, maxBlocks int, policy ClaudeStreamToolPolicy) (*ClaudeStream, error) {
	if policy.MaxBodyBytes <= 0 {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	processor, err := NewClaudeStream(resolver, maxFrameBytes, maxBlocks)
	if err != nil {
		return nil, err
	}
	processor.tools = &policy
	return processor, nil
}

func (s *ClaudeStream) Feed(ctx context.Context, fragment []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, ResponseFailure(err)
	}
	if s.tools != nil && len(fragment) > s.tools.MaxBodyBytes {
		return nil, claudeStreamFailure(ErrClaudeToolBudget)
	}
	batch := s.newBatch(ctx)
	frames, err := s.framer.Feed(ctx, fragment, batch.validate)
	if err != nil {
		return nil, claudeStreamFailure(err)
	}
	s.pendingBytes += len(fragment)
	for _, frame := range frames {
		s.pendingBytes -= len(frame.Bytes)
	}
	batch.commit()
	return batch.output, nil
}

func (s *ClaudeStream) Finish(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, ResponseFailure(err)
	}
	batch := s.newBatch(ctx)
	// sseFramer need not call its validator for an empty batch. If no wire is
	// pending, check this precondition before Finish can mark the framer closed.
	// With pending wire, Finish either fails framing or invokes our validator.
	if s.pendingBytes == 0 && batch.hasOpenBlock() {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	_, err := s.framer.Finish(ctx, func(frames []sseFrame) error {
		if err := batch.validate(frames); err != nil {
			return err
		}
		if batch.hasOpenBlock() {
			return &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
		return nil
	})
	if err != nil {
		return nil, claudeStreamFailure(err)
	}
	s.pendingBytes = 0
	batch.commit()
	return batch.output, nil
}

// Copy only touched tail values (their pending storage is an array). The framer
// owns its transaction: never copy it, mutate its read-only frames or reenter it.
type claudeStreamBatch struct {
	owner         *ClaudeStream
	ctx           context.Context
	channels      map[claudeBlockIndex]claudeStreamBlock
	created       int
	seenFrame     bool
	terminal      bool
	retainedBytes int
	output        []byte
}

func (s *ClaudeStream) newBatch(ctx context.Context) *claudeStreamBatch {
	return &claudeStreamBatch{owner: s, ctx: ctx, channels: make(map[claudeBlockIndex]claudeStreamBlock),
		seenFrame: s.seenFrame, terminal: s.terminal, retainedBytes: s.retainedBytes}
}

func (b *claudeStreamBatch) block(index claudeBlockIndex) (claudeStreamBlock, bool) {
	if block, ok := b.channels[index]; ok {
		return block, true
	}
	block, ok := b.owner.channels[index]
	return block, ok
}

func (b *claudeStreamBatch) hasOpenBlock() bool {
	for index := range b.owner.channels {
		if block, _ := b.block(index); !block.closed {
			return true
		}
	}
	for _, block := range b.channels {
		if !block.closed {
			return true
		}
	}
	return false
}

func (b *claudeStreamBatch) commit() {
	for index, block := range b.channels {
		b.owner.channels[index] = block
	}
	b.owner.seenFrame, b.owner.terminal = b.seenFrame, b.terminal
	b.owner.retainedBytes = b.retainedBytes
}

func (b *claudeStreamBatch) reserve(size int) error {
	if b.owner.tools != nil {
		// Subtract before adding so even a MaxInt policy cannot overflow.
		if size > b.owner.tools.MaxBodyBytes-b.retainedBytes {
			return ErrClaudeToolBudget
		}
		b.retainedBytes += size
	}
	return nil
}

func (b *claudeStreamBatch) appendOutput(wire []byte) error {
	if b.owner.tools != nil && len(wire) > b.owner.tools.MaxBodyBytes-len(b.output) {
		return ErrClaudeToolBudget
	}
	b.output = append(b.output, wire...)
	return nil
}

func (b *claudeStreamBatch) validate(frames []sseFrame) error {
	for _, frame := range frames {
		if err := b.ctx.Err(); err != nil {
			return err
		}
		event, err := parseClaudeSSEFrame(frame.Bytes, !b.seenFrame)
		if err != nil {
			return err
		}
		b.seenFrame = true
		wire := frame.Bytes
		if event != nil {
			wire, err = b.transform(event, wire)
			if err != nil {
				return err
			}
		}
		if err := b.appendOutput(wire); err != nil {
			return err
		}
	}
	return nil
}

func (b *claudeStreamBatch) transform(event *claudeStreamEvent, wire []byte) ([]byte, error) {
	invalid := &domain.Error{Code: domain.ErrorCodeInvalidInput}
	unsupported := &domain.Error{Code: domain.ErrorCodeInvalidWireFormat}
	if b.terminal {
		return nil, invalid
	}
	switch event.kind {
	case claudeBlockStart:
		content, ok := event.object.field("content_block").(*jsonObject)
		if !ok {
			return nil, invalid
		}
		kind, ok := stringValue(content.field("type"))
		if !ok || kind == "" {
			return nil, invalid
		}
		block := claudeStreamBlock{kind: claudeBlockKind(kind)}
		switch {
		case block.kind == claudeTextBlock:
			text, ok := stringValue(content.field("text"))
			if !ok || text != "" || len(content.fields) != 2 {
				return nil, unsupported
			}
			block.tail = *newTail(b.owner.resolver)
		case block.kind == claudeToolBlock && b.owner.tools != nil:
			if len(content.fields) != 4 {
				return nil, unsupported
			}
			id, idOK := stringValue(content.field("id"))
			name, nameOK := stringValue(content.field("name"))
			input, inputOK := content.field("input").(*jsonObject)
			if !idOK || id == "" || !nameOK || name == "" || !inputOK || len(input.fields) != 0 {
				return nil, unsupported
			}
			block.toolID = claudeToolID(id)
			for _, previous := range b.owner.channels {
				if previous.toolID == block.toolID {
					return nil, invalid
				}
			}
			for _, previous := range b.channels {
				if previous.toolID == block.toolID {
					return nil, invalid
				}
			}
		default:
			block.kind = claudeOpaqueBlock
		}
		if _, exists := b.block(event.index); exists {
			return nil, invalid
		}
		if len(b.owner.channels)+b.created == b.owner.maxBlocks {
			return nil, ErrClaudeChannelLimit
		}
		if err := b.reserve(len(event.index)); err != nil {
			return nil, err
		}
		if err := b.reserve(len(block.toolID)); err != nil {
			return nil, err
		}
		b.channels[event.index] = block
		b.created++
	case claudeBlockDelta:
		block, exists := b.block(event.index)
		if !exists || block.closed {
			return nil, invalid
		}
		if block.kind == claudeOpaqueBlock {
			return wire, nil
		}
		delta, ok := event.object.field("delta").(*jsonObject)
		if !ok {
			return nil, invalid
		}
		kind, _ := stringValue(delta.field("type"))
		if len(delta.fields) != 2 {
			return nil, unsupported
		}
		var node *jsonString
		var text string
		var err error
		switch {
		case block.kind == claudeTextBlock && claudeDeltaKind(kind) == claudeTextDelta:
			node, ok = delta.field("text").(*jsonString)
			if !ok {
				return nil, invalid
			}
			text, err = block.tail.Feed(b.ctx, node.value)
		case block.kind == claudeToolBlock && claudeDeltaKind(kind) == claudeInputDelta:
			node, ok = delta.field("partial_json").(*jsonString)
			if !ok {
				return nil, invalid
			}
			if err := b.reserve(len(node.value)); err != nil {
				return nil, err
			}
			block.arguments += node.value
			block.hasArguments = true
			// Emit only an empty string while retaining the immutable arguments.
		default:
			return nil, unsupported
		}
		if err != nil {
			return nil, err
		}
		editor := responseRestorer{}
		if err := editor.replaceString(node, text); err != nil {
			return nil, err
		}
		wire, err = event.applyEdits(wire, editor.edits)
		if err != nil {
			return nil, err
		}
		b.channels[event.index] = block
	case claudeBlockStop:
		block, exists := b.block(event.index)
		if !exists || block.closed {
			return nil, invalid
		}
		var suffix string
		var err error
		kind, field := claudeTextDelta, "text"
		if block.kind == claudeToolBlock {
			kind, field = claudeInputDelta, "partial_json"
			if block.hasArguments {
				editor := responseRestorer{ctx: b.ctx, resolver: b.owner.resolver}
				suffix, err = editor.restoreArgumentObject(block.arguments)
			}
		} else if block.kind == claudeTextBlock {
			suffix, err = block.tail.Finish(b.ctx)
		}
		if err != nil {
			return nil, err
		}
		if suffix != "" {
			literal, err := encodeJSONString(suffix)
			if err != nil {
				return nil, invalid
			}
			flush := "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":" +
				string(event.index) + ",\"delta\":{\"type\":\"" + string(kind) + "\",\"" + field + "\":" + literal + "}}\n\n"
			if err := b.appendOutput([]byte(flush)); err != nil {
				return nil, err
			}
		}
		b.retainedBytes -= len(block.arguments)
		block.arguments = ""
		block.closed = true
		b.channels[event.index] = block
	case claudeMessageStart:
		message, ok := event.object.field("message").(*jsonObject)
		if !ok {
			return nil, invalid
		}
		content, ok := jsonArrayItems(message.field("content"))
		if !ok || len(content) != 0 {
			return nil, unsupported
		}
	case claudeMessageDelta:
		if b.owner.tools != nil && b.hasOpenBlock() {
			return nil, invalid
		}
		delta, ok := event.object.field("delta").(*jsonObject)
		if !ok {
			return nil, invalid
		}
		for field := range delta.fields {
			if field != "stop_reason" && field != "stop_sequence" {
				return nil, unsupported
			}
		}
		if reason, ok := stringValue(delta.field("stop_reason")); !ok || reason == "" {
			return nil, invalid
		}
		switch delta.field("stop_sequence").(type) {
		case *jsonString, jsonNull:
		default:
			return nil, invalid
		}
	case claudePing:
	case claudeMessageStop, claudeError:
		if b.hasOpenBlock() {
			return nil, invalid
		}
		b.terminal = true
	default:
		return wire, nil
	}
	return wire, nil
}

type claudeStreamEvent struct {
	*sseJSONEvent
	kind  claudeEventKind
	index claudeBlockIndex
}

func parseClaudeSSEFrame(wire []byte, first bool) (*claudeStreamEvent, error) {
	parsed, err := parseSSEJSONFrame(wire, first, false)
	if err != nil || parsed == nil {
		return nil, err
	}
	event := &claudeStreamEvent{sseJSONEvent: parsed, kind: claudeEventKind(parsed.kind)}
	switch event.kind {
	case claudeBlockStart, claudeBlockDelta, claudeBlockStop:
		index, ok := nonnegativeJSONIndex(parsed.object.field("index"))
		if !ok {
			return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
		event.index = claudeBlockIndex(index)
	}
	return event, nil
}

func claudeStreamFailure(err error) error {
	for _, safe := range []error{ErrSSEInvalidBudget, ErrSSEFrameTooLarge, ErrSSEIncompleteFrame,
		ErrSSEInvalidUTF8, ErrSSEFinished, ErrClaudeChannelLimit, ErrClaudeToolBudget} {
		if errors.Is(err, safe) {
			return errors.Join(&domain.Error{Code: domain.ErrorCodeInvalidInput}, safe)
		}
	}
	return ResponseFailure(err)
}
