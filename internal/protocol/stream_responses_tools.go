package protocol

import (
	"llm-guard/internal/domain"
	"llm-guard/internal/payload"

	"crypto/sha256"
	"encoding/json"
	"errors"
)

// ResponsesStreamToolPolicy bounds tool inputs and reasoning stream state.
// MaxBodyBytes bounds each Feed input, each Feed/Finish output and the aggregate
// retained argument + identity bytes of ALL items and text channels. Tombstones
// retain identity bytes but release argument buffers at the tool input terminal. Pending
// wire is separately bounded by maxFrameBytes, and maxChannels caps both item
// and text-part counts including tombstones. All limits must be positive.
type ResponsesStreamToolPolicy struct {
	MaxBodyBytes int
}

var ErrResponsesToolBudget = errors.New("Responses tool stream byte budget exceeded")

// NewResponsesStreamWithTools supports function and custom tool calls alongside
// text and reasoning. Added items require empty input and nonempty id/call_id/name.
// When present, status and namespace must match the item stage and identity.
// Each output index, item ID and call ID is bound once, including tombstones.
// Subsequent snapshots must retain that identity and use status:completed.
// Unrelated metadata is not traversed or rewritten.
//
// Exact argument delta strings are retained separately for each item and emitted
// as empty delta fields. The terminal input must match their concatenation.
// JSON function arguments restore only string leaves. Custom inputs restore as
// text. A full restored delta is inserted before the terminal when required.
// Later item.done/completed arguments must match the vetted source; a fixed-size
// digest and byte length bind those snapshots without retaining argument history.
//
// For a native snapshot-only tool call, item.done supplies the input. The
// compatibility function translator still requires matching argument deltas.
// EOF/disconnect never invents a terminal or publishes open argument buffers.
// Calls are sequential and transport fragments must be supplied exactly once.
func NewResponsesStreamWithTools(resolver payload.Resolver, maxFrameBytes, maxChannels int, policy ResponsesStreamToolPolicy) (*ResponsesStream, error) {
	if policy.MaxBodyBytes <= 0 {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	processor, err := NewResponsesStream(resolver, maxFrameBytes, maxChannels)
	if err != nil {
		return nil, err
	}
	processor.tools = &policy
	return processor, nil
}

type responsesCallID string

type responsesToolIdentity struct {
	callID       responsesCallID
	name         string
	namespace    string
	hasNamespace bool
}

type responsesStreamTool struct {
	identity       responsesToolIdentity
	arguments      string // immutable: a draft never mutates its owner's buffer
	done           bool
	seenDelta      bool
	argumentDigest [sha256.Size]byte
	argumentBytes  int
}

type responsesToolStatus string

const (
	responsesToolInProgress responsesToolStatus = "in_progress"
	responsesToolCompleted  responsesToolStatus = "completed"
)

type responsesParsedItem struct {
	object    *jsonObject
	state     responsesStreamItem
	content   []any
	arguments *jsonString
	status    responsesToolStatus
}

func (b *responsesStreamBatch) parseItem(object *jsonObject) (responsesParsedItem, error) {
	invalid := &domain.Error{Code: domain.ErrorCodeInvalidInput}
	kind, _ := stringValue(object.field("type"))
	parsed := responsesParsedItem{object: object, state: responsesStreamItem{kind: responsesItemKind(kind)}}
	switch parsed.state.kind {
	case responsesMessageItem:
		id, content, err := responsesMessage(object)
		parsed.state.id, parsed.content = id, content
		return parsed, err
	case responsesReasoningItem:
		if b.owner.tools == nil {
			return parsed, &domain.Error{Code: domain.ErrorCodeInvalidWireFormat}
		}
		id, ok := nonemptyString(object.field("id"))
		if !ok || !validResponsesReasoning(object) {
			return parsed, invalid
		}
		parsed.state.id = responsesItemID(id)
		return parsed, nil
	case responsesFunctionItem, responsesCustomItem:
		if b.owner.tools == nil {
			return parsed, &domain.Error{Code: domain.ErrorCodeInvalidWireFormat}
		}
	default:
		return parsed, &domain.Error{Code: domain.ErrorCodeInvalidWireFormat}
	}
	id, idOK := stringValue(object.field("id"))
	callID, callOK := stringValue(object.field("call_id"))
	name, nameOK := stringValue(object.field("name"))
	status, statusOK := stringValue(object.field("status"))
	arguments, argsOK := object.field(parsed.state.kind.toolInputField()).(*jsonString)
	optionalStatus := object.field("status") == nil
	if !idOK || id == "" || !callOK || callID == "" || !nameOK || name == "" || !argsOK || !statusOK && !optionalStatus {
		return parsed, invalid
	}
	parsed.state.id = responsesItemID(id)
	parsed.state.tool.identity = responsesToolIdentity{callID: responsesCallID(callID), name: name}
	if value, present := object.fields["namespace"]; present {
		namespace, ok := stringValue(value)
		if !ok {
			return parsed, invalid
		}
		parsed.state.tool.identity.namespace, parsed.state.tool.identity.hasNamespace = namespace, true
	}
	parsed.status, parsed.arguments = responsesToolStatus(status), arguments
	return parsed, nil
}

func (kind responsesItemKind) isTool() bool {
	return kind == responsesFunctionItem || kind == responsesCustomItem
}

func (kind responsesItemKind) toolInputField() string {
	if kind == responsesCustomItem {
		return "input"
	}
	return "arguments"
}

func (item responsesParsedItem) hasToolStatus(expected responsesToolStatus) bool {
	return item.status == expected || item.object.field("status") == nil
}

func (b *responsesStreamBatch) reserveBytes(sizes ...int) error {
	if b.owner.tools != nil {
		for _, size := range sizes {
			// Subtract first so even MaxInt limits cannot overflow.
			if size > b.owner.tools.MaxBodyBytes-b.retainedBytes {
				return ErrResponsesToolBudget
			}
			b.retainedBytes += size
		}
	}
	return nil
}

func (b *responsesStreamBatch) transformItem(index responsesOutputIndex, object *jsonObject, event *sseJSONEvent, r *responseRestorer) error {
	invalid := &domain.Error{Code: domain.ErrorCodeInvalidInput}
	parsed, err := b.parseItem(object)
	if err != nil {
		return err
	}
	item := parsed.state
	previous, exists := b.items[index]
	if responsesEventKind(event.kind) == responsesItemAdded {
		if exists {
			return invalid
		}
		if len(parsed.content) != 0 || item.kind.isTool() && (parsed.arguments.value != "" || !parsed.hasToolStatus(responsesToolInProgress)) {
			return &domain.Error{Code: domain.ErrorCodeInvalidWireFormat}
		}
		for _, previous := range b.items {
			if previous.id == item.id || item.kind.isTool() && previous.kind.isTool() && previous.tool.identity.callID == item.tool.identity.callID {
				return invalid
			}
		}
		if len(b.items) == b.owner.maxChannels {
			return ErrResponsesChannelLimit
		}
		identity := item.tool.identity
		if err := b.reserveBytes(len(index), len(item.id), len(identity.callID), len(identity.name), len(identity.namespace)); err != nil {
			return err
		}
		if item.kind == responsesReasoningItem {
			if err := restoreResponsesReasoning(r, object); err != nil {
				return err
			}
		}
		b.items[index] = item
		return nil
	}
	if !exists || previous.closed || previous.id != item.id {
		return invalid
	}
	for key, channel := range b.channels {
		if key.output == index && channel.stage != responsesPartClosed {
			return invalid
		}
	}
	// A native tool may provide its full input only in item.done.
	if previous.kind == item.kind && item.kind.isTool() && !previous.tool.done && !previous.tool.seenDelta &&
		(item.kind == responsesCustomItem || !event.named) {
		previous.tool.seal(parsed.arguments.value)
	}
	if err := restoreResponsesItem(r, previous, parsed); err != nil {
		return err
	}
	previous.closed = true
	b.items[index] = previous
	return nil
}

func restoreResponsesItem(r *responseRestorer, previous responsesStreamItem, parsed responsesParsedItem) error {
	invalid := &domain.Error{Code: domain.ErrorCodeInvalidInput}
	if previous.kind != parsed.state.kind {
		return invalid
	}
	switch previous.kind {
	case responsesMessageItem:
		return restoreResponsesParts(r, parsed.content, responsesOutputText)
	case responsesReasoningItem:
		return restoreResponsesReasoning(r, parsed.object)
	}
	tool := previous.tool
	if !tool.done || !parsed.hasToolStatus(responsesToolCompleted) || tool.identity != parsed.state.tool.identity ||
		len(parsed.arguments.value) != tool.argumentBytes || sha256.Sum256([]byte(parsed.arguments.value)) != tool.argumentDigest {
		return invalid
	}
	if previous.kind == responsesCustomItem {
		return r.text(parsed.arguments)
	}
	return r.arguments(parsed.arguments)
}

func (tool *responsesStreamTool) seal(text string) {
	tool.argumentDigest, tool.argumentBytes = sha256.Sum256([]byte(text)), len(text)
	tool.arguments, tool.done = "", true
}

type responsesArgumentDelta struct {
	Type     responsesEventKind `json:"type"`
	Sequence json.Number        `json:"sequence_number,omitempty"`
	Item     responsesItemID    `json:"item_id"`
	Output   json.Number        `json:"output_index"`
	Delta    string             `json:"delta"`
}

func (b *responsesStreamBatch) transformArguments(event *sseJSONEvent, kind responsesEventKind, r *responseRestorer) ([]byte, error) {
	invalid := &domain.Error{Code: domain.ErrorCodeInvalidInput}
	object := event.object
	output, outputOK := nonnegativeJSONIndex(object.field("output_index"))
	id, idOK := nonemptyString(object.field("item_id"))
	index := responsesOutputIndex(output)
	item, exists := b.items[index]
	expected, deltaKind := responsesFunctionItem, responsesArgsDelta
	if kind == responsesCustomDelta || kind == responsesCustomDone {
		expected, deltaKind = responsesCustomItem, responsesCustomDelta
	}
	if !outputOK || !idOK || !exists || item.id != responsesItemID(id) || item.kind != expected || item.closed || item.tool.done {
		return nil, invalid
	}
	field := "delta"
	if kind != deltaKind {
		field = item.kind.toolInputField()
	}
	node, ok := object.field(field).(*jsonString)
	if !ok {
		return nil, invalid
	}
	if kind == deltaKind {
		if err := b.reserveBytes(len(node.value)); err != nil {
			return nil, err
		}
		item.tool.arguments += node.value
		item.tool.seenDelta = true
		b.items[index] = item
		return nil, r.replaceString(node, "")
	}
	requireDeltas := expected == responsesFunctionItem && event.named
	if node.value != item.tool.arguments && (requireDeltas || item.tool.seenDelta) {
		return nil, invalid
	}
	var restored string
	var err error
	if expected == responsesCustomItem {
		restored, err = payload.RestoreText(r.ctx, r.resolver, node.value)
	} else {
		restored, err = r.restoreArgumentObject(node.value)
	}
	if err != nil {
		return nil, err
	}
	if err := r.replaceString(node, restored); err != nil {
		return nil, err
	}
	var prefix []byte
	if requireDeltas || item.tool.seenDelta {
		sequence, err := b.reserveDeltaSequence(event)
		if err != nil {
			return nil, err
		}
		delta := responsesArgumentDelta{Type: deltaKind, Sequence: sequence, Item: item.id, Output: json.Number(index), Delta: restored}
		prefix, err = responsesDeltaFrame(event, deltaKind, delta)
		if err != nil {
			return nil, err
		}
	}
	b.retainedBytes -= len(item.tool.arguments)
	item.tool.seal(node.value)
	b.items[index] = item
	return prefix, nil
}
