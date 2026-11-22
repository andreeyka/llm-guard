package protocol

import (
	"bytes"
	"context"
	"llm-guard/internal/domain"
	"llm-guard/internal/payload"

	"encoding/json"
	"errors"
	"maps"
	"math"
	"strconv"
)

type responsesEventKind string

const (
	responsesCreated     responsesEventKind = "response.created"
	responsesInProgress  responsesEventKind = "response.in_progress"
	responsesItemAdded   responsesEventKind = "response.output_item.added"
	responsesPartAdded   responsesEventKind = "response.content_part.added"
	responsesTextDelta   responsesEventKind = "response.output_text.delta"
	responsesTextDone    responsesEventKind = "response.output_text.done"
	responsesArgsDelta   responsesEventKind = "response.function_call_arguments.delta"
	responsesArgsDone    responsesEventKind = "response.function_call_arguments.done"
	responsesPartDone    responsesEventKind = "response.content_part.done"
	responsesItemDone    responsesEventKind = "response.output_item.done"
	responsesCompleted   responsesEventKind = "response.completed"
	responsesCustomDelta responsesEventKind = "response.custom_tool_call_input.delta"
	responsesCustomDone  responsesEventKind = "response.custom_tool_call_input.done"
)

// Exact nonnegative JSON integer lexemes: no float conversion or array offsets.
type responsesOutputIndex string
type responsesContentIndex string
type responsesItemID string

type responsesChannelID struct {
	output  responsesOutputIndex
	item    responsesItemID
	content responsesContentIndex
	kind    responsesTextKind
}

type responsesPartStage uint8

const (
	responsesPartOpen responsesPartStage = iota
	responsesPartTextDone
	responsesPartClosed
)

type responsesStreamChannel struct {
	tail  tail
	stage responsesPartStage
}

type responsesItemKind string

const (
	responsesMessageItem   responsesItemKind = "message"
	responsesFunctionItem  responsesItemKind = "function_call"
	responsesCustomItem    responsesItemKind = "custom_tool_call"
	responsesReasoningItem responsesItemKind = "reasoning"
)

type responsesStreamItem struct {
	id     responsesItemID
	kind   responsesItemKind
	closed bool
	tool   responsesStreamTool
}

var ErrResponsesChannelLimit = errors.New("Responses channel budget exceeded")

// The pinned translators use an incrementing signed integer. Support exact
// nonnegative int64 counters, rejecting overflow rather than wrapping/guessing.
type responsesSequenceState struct {
	lastInput int64
	inserted  int64
	seen      bool
}

// Only a suffix and the real terminal's channel identity/counter are emitted.
// Existing empty logprobs can be carried over; absent metadata stays absent.
type responsesSuffixDelta struct {
	Type     responsesEventKind `json:"type"`
	Sequence json.Number        `json:"sequence_number,omitempty"`
	Item     responsesItemID    `json:"item_id"`
	Output   json.Number        `json:"output_index"`
	Content  json.Number        `json:"content_index,omitempty"`
	Summary  json.Number        `json:"summary_index,omitempty"`
	Delta    string             `json:"delta"`
	Logprobs *[]json.RawMessage `json:"logprobs,omitempty"`
}

// ResponsesStream transforms Responses JSON SSE events from CLIProxyAPI v8.0.79.
// Responses events may carry an SSE event name or only a JSON type.
// Hook registration and routing belong to the caller. One instance uses one
// request's existing lease; discard it on disconnect, without lifecycle writes.
//
// NewResponsesStream restores only output_text deltas and text/part/item/completed
// snapshots. Added message/part content must be empty, as in those translators.
// NewResponsesStreamWithTools also restores reasoning and bounded tool inputs.
// Refusal/media, unknown events, alternate terminals, bare JSON and [DONE]
// are rejected. IDs, encrypted reasoning,
// annotations, logprobs and all other opaque metadata retain their exact bytes.
//
// maxChannels bounds both the unique output items and the unique composite
// text and reasoning channels, including closed tombstones.
// The text path retains only fixed-size Tails, IDs, indexes and lifecycle flags,
// never text history or provider snapshots. The tool opt-in additionally retains
// bounded open arguments and identity metadata. maxFrameBytes bounds pending wire blocks.
// Each complete batch privately copies the bounded registries; sseFramer's
// validator commits framing first, then this object commits channels/output.
// Errors and cancellation publish no bytes or partial state from that call.
//
// Compatibility translators assign nextSeq() to every event and emit text.done,
// part.done, item.done, then completed. The pinned HTTP writer forwards raw SSE
// and repairs missing completed.output from item.done; it does not renumber text
// events. A literal tail is emitted in a delta immediately before
// its real text.done, using that terminal's channel and current sequence slot.
// Only the real event's sequence_number and subsequent counters shift by the
// accumulated insertions. All other bytes are retained apart from selected text
// or argument restoration. Present counters must strictly increase and fit nonnegative int64;
// checked output arithmetic rejects overflow. Counter/channel/output changes
// commit together inside the shared framer's transaction. Finish remains only
// transport EOF, never an invented protocol terminal. Actual host/client
// qualification is separate from this pure transform's synthetic tests.
type ResponsesStream struct {
	resolver payload.Resolver

	framer        *sseFramer
	maxChannels   int
	items         map[responsesOutputIndex]responsesStreamItem
	channels      map[responsesChannelID]responsesStreamChannel
	sequence      responsesSequenceState
	seenFrame     bool
	seenEvent     bool
	terminal      bool
	pendingBytes  int
	tools         *ResponsesStreamToolPolicy
	retainedBytes int
}

func NewResponsesStream(resolver payload.Resolver, maxFrameBytes, maxChannels int) (*ResponsesStream, error) {
	if maxChannels <= 0 {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	framer, err := newSSEFramer(maxFrameBytes)
	if err != nil {
		return nil, responsesStreamFailure(err)
	}
	return &ResponsesStream{resolver: resolver, framer: framer, maxChannels: maxChannels,
		items: make(map[responsesOutputIndex]responsesStreamItem), channels: make(map[responsesChannelID]responsesStreamChannel)}, nil
}

// FeedChunk accepts a CLIProxyAPI executor chunk. The native Codex executor
// emits complete data records without line endings. Compatibility translators
// already emit framed SSE. Complete native records take the same validation path.
func (s *ResponsesStream) FeedChunk(ctx context.Context, chunk []byte) ([]byte, error) {
	if s.pendingBytes == 0 && bytes.IndexAny(chunk, "\r\n") < 0 {
		if data, ok := bytes.CutPrefix(chunk, []byte("data:")); ok && json.Valid(data) {
			wire := make([]byte, len(chunk)+2)
			copy(wire, chunk)
			wire[len(chunk)], wire[len(chunk)+1] = '\n', '\n'
			return s.Feed(ctx, wire)
		}
	}
	return s.Feed(ctx, chunk)
}

func (s *ResponsesStream) Feed(ctx context.Context, fragment []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, ResponseFailure(err)
	}
	if s.tools != nil && len(fragment) > s.tools.MaxBodyBytes {
		return nil, responsesStreamFailure(ErrResponsesToolBudget)
	}
	batch := s.newBatch(ctx)
	frames, err := s.framer.Feed(ctx, fragment, batch.validate)
	if err != nil {
		return nil, responsesStreamFailure(err)
	}
	s.pendingBytes += len(fragment)
	for _, frame := range frames {
		s.pendingBytes -= len(frame.Bytes)
	}
	batch.commit()
	return batch.output, nil
}

func (s *ResponsesStream) Finish(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, ResponseFailure(err)
	}
	batch := s.newBatch(ctx)
	// Empty-batch Finish does not invoke sseFramer's validator. Check before it
	// can close the framer; pending final-CR events are checked inside validation.
	if s.pendingBytes == 0 && s.seenEvent && !s.terminal {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	_, err := s.framer.Finish(ctx, func(frames []sseFrame) error {
		if err := batch.validate(frames); err != nil {
			return err
		}
		if batch.seenEvent && !batch.terminal {
			return &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
		return nil
	})
	if err != nil {
		return nil, responsesStreamFailure(err)
	}
	s.pendingBytes = 0
	batch.commit()
	return batch.output, nil
}

type responsesStreamBatch struct {
	owner                          *ResponsesStream
	ctx                            context.Context
	items                          map[responsesOutputIndex]responsesStreamItem
	channels                       map[responsesChannelID]responsesStreamChannel
	sequence                       responsesSequenceState
	seenFrame, seenEvent, terminal bool
	output                         []byte
	retainedBytes                  int
}

func (s *ResponsesStream) newBatch(ctx context.Context) *responsesStreamBatch {
	return &responsesStreamBatch{owner: s, ctx: ctx, sequence: s.sequence, seenFrame: s.seenFrame, seenEvent: s.seenEvent, terminal: s.terminal,
		retainedBytes: s.retainedBytes}
}

func (b *responsesStreamBatch) commit() {
	if b.items != nil {
		b.owner.items, b.owner.channels = b.items, b.channels
	}
	b.owner.sequence = b.sequence
	b.owner.retainedBytes = b.retainedBytes
	b.owner.seenFrame, b.owner.seenEvent, b.owner.terminal = b.seenFrame, b.seenEvent, b.terminal
}

func (b *responsesStreamBatch) validate(frames []sseFrame) error {
	// Do not clone registries for byte fragments without a complete wire block.
	b.items, b.channels = maps.Clone(b.owner.items), maps.Clone(b.owner.channels)
	for _, frame := range frames {
		if err := b.ctx.Err(); err != nil {
			return err
		}
		event, err := parseSSEJSONFrame(frame.Bytes, !b.seenFrame, true)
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
			b.seenEvent = true
		}
		if b.owner.tools != nil && len(wire) > b.owner.tools.MaxBodyBytes-len(b.output) {
			return ErrResponsesToolBudget
		}
		b.output = append(b.output, wire...)
	}
	return nil
}

func (b *responsesStreamBatch) transform(event *sseJSONEvent, wire []byte) ([]byte, error) {
	invalid := &domain.Error{Code: domain.ErrorCodeInvalidInput}
	unsupported := &domain.Error{Code: domain.ErrorCodeInvalidWireFormat}
	if b.terminal {
		return nil, invalid
	}
	sequence, err := b.acceptSequence(event)
	if err != nil {
		return nil, err
	}
	var prefix []byte
	r := responseRestorer{ctx: b.ctx, resolver: b.owner.resolver}
	kind := responsesEventKind(event.kind)
	switch kind {
	case responsesCreated, responsesInProgress:
		response, ok := event.object.field("response").(*jsonObject)
		if !ok {
			return nil, invalid
		}
		value, present := response.fields["output"]
		output, ok := jsonArrayItems(value)
		if !present && !event.named {
			break
		}
		if !ok || len(output) != 0 {
			return nil, unsupported
		}
	case responsesItemAdded, responsesItemDone:
		index, ok := nonnegativeJSONIndex(event.object.field("output_index"))
		if !ok {
			return nil, invalid
		}
		item, ok := event.object.field("item").(*jsonObject)
		if !ok {
			return nil, invalid
		}
		if err := b.transformItem(responsesOutputIndex(index), item, event, &r); err != nil {
			return nil, err
		}
	case responsesArgsDelta, responsesArgsDone, responsesCustomDelta, responsesCustomDone:
		if b.owner.tools == nil {
			return nil, unsupported
		}
		prefix, err = b.transformArguments(event, kind, &r)
		if err != nil {
			return nil, err
		}
	case responsesPartAdded, responsesTextDelta, responsesTextDone, responsesPartDone,
		responsesSummaryPartAdded, responsesSummaryDelta, responsesSummaryDone, responsesSummaryPartDone,
		responsesReasoningDelta, responsesReasoningDone:
		prefix, err = b.transformText(event, kind, &r)
		if err != nil {
			return nil, err
		}
	case responsesCompleted:
		for _, item := range b.items {
			if !item.closed {
				return nil, invalid
			}
		}
		response, ok := event.object.field("response").(*jsonObject)
		if !ok {
			return nil, invalid
		}
		// The pinned Claude translator omits output for an empty result. The
		// HTTP writer owns missing/empty output repair from recorded item.done;
		// preserve omission here, but never accept a malformed present value.
		value, present := response.fields["output"]
		output, ok := jsonArrayItems(value)
		if present && !ok {
			return nil, invalid
		}
		seen := make(map[responsesItemID]struct{}, len(output))
		for _, value := range output {
			item, ok := value.(*jsonObject)
			if !ok {
				return nil, invalid
			}
			parsed, err := b.parseItem(item)
			if err != nil {
				return nil, err
			}
			if _, duplicate := seen[parsed.state.id]; duplicate {
				return nil, invalid
			}
			seen[parsed.state.id] = struct{}{}
			var previous responsesStreamItem
			for _, candidate := range b.items {
				if candidate.id == parsed.state.id {
					previous = candidate
					break
				}
			}
			if !previous.closed {
				return nil, invalid
			}
			if err := restoreResponsesItem(&r, previous, parsed); err != nil {
				return nil, err
			}
		}
		b.terminal = true
	default:
		return nil, unsupported
	}
	if sequence != nil && b.sequence.inserted != 0 {
		// reserveDeltaSequence has already checked room for any insertion.
		r.edits = append(r.edits, domain.BodyEdit{Start: sequence.start, End: sequence.end,
			Replacement: strconv.FormatInt(b.sequence.lastInput+b.sequence.inserted, 10)})
	}
	transformed, err := event.applyEdits(wire, r.edits)
	if err != nil {
		return nil, err
	}
	if len(prefix) == 0 {
		return transformed, nil
	}
	return append(prefix, transformed...), nil
}

func (b *responsesStreamBatch) acceptSequence(event *sseJSONEvent) (*jsonNumber, error) {
	invalid := &domain.Error{Code: domain.ErrorCodeInvalidInput}
	value, present := event.object.fields["sequence_number"]
	if !present && !event.named {
		return nil, nil
	}
	if _, ok := nonnegativeJSONIndex(value); !ok {
		return nil, invalid
	}
	sequence := value.(*jsonNumber)
	input, err := sequence.Int64()
	if err != nil || (b.sequence.seen && input <= b.sequence.lastInput) || input > math.MaxInt64-b.sequence.inserted {
		return nil, invalid
	}
	b.sequence.lastInput, b.sequence.seen = input, true
	return sequence, nil
}

// Text tails and complete tool arguments share one checked insertion counter.
func (b *responsesStreamBatch) reserveDeltaSequence(event *sseJSONEvent) (json.Number, error) {
	if event.object.field("sequence_number") == nil {
		return "", nil
	}
	if b.sequence.lastInput == math.MaxInt64-b.sequence.inserted {
		return "", &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	sequence := json.Number(strconv.FormatInt(b.sequence.lastInput+b.sequence.inserted, 10))
	b.sequence.inserted++
	return sequence, nil
}

func responsesDeltaFrame(event *sseJSONEvent, kind responsesEventKind, delta any) ([]byte, error) {
	var frame bytes.Buffer
	if event.named {
		frame.WriteString("event: " + string(kind) + "\n")
	}
	frame.WriteString("data: ")
	encoder := json.NewEncoder(&frame)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(delta); err != nil {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	frame.WriteByte('\n')
	return frame.Bytes(), nil
}

func responsesMessage(item *jsonObject) (responsesItemID, []any, error) {
	kind, _ := stringValue(item.field("type"))
	if responsesItemKind(kind) != responsesMessageItem {
		return "", nil, &domain.Error{Code: domain.ErrorCodeInvalidWireFormat}
	}
	id, okID := stringValue(item.field("id"))
	content, okContent := jsonArrayItems(item.field("content"))
	if !okID || id == "" || !okContent {
		return "", nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	return responsesItemID(id), content, nil
}

func responsesPartText(value any, expected responsesTextKind) (*jsonString, error) {
	part, ok := value.(*jsonObject)
	if !ok {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	kind, _ := stringValue(part.field("type"))
	if responsesTextKind(kind) != expected {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidWireFormat}
	}
	node, ok := part.field("text").(*jsonString)
	if !ok {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	return node, nil
}

func restoreResponsesParts(r *responseRestorer, parts []any, kind responsesTextKind) error {
	for _, value := range parts {
		node, err := responsesPartText(value, kind)
		if err != nil {
			return err
		}
		if err := r.text(node); err != nil {
			return err
		}
	}
	return nil
}

func responsesStreamFailure(err error) error {
	for _, safe := range []error{ErrSSEInvalidBudget, ErrSSEFrameTooLarge, ErrSSEIncompleteFrame,
		ErrSSEInvalidUTF8, ErrSSEFinished, ErrResponsesChannelLimit, ErrResponsesToolBudget} {
		if errors.Is(err, safe) {
			return errors.Join(&domain.Error{Code: domain.ErrorCodeInvalidInput}, safe)
		}
	}
	return ResponseFailure(err)
}
