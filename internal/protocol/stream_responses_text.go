package protocol

import (
	"encoding/json"
	"llm-guard/internal/domain"
)

const (
	responsesSummaryPartAdded responsesEventKind = "response.reasoning_summary_part.added"
	responsesSummaryDelta     responsesEventKind = "response.reasoning_summary_text.delta"
	responsesSummaryDone      responsesEventKind = "response.reasoning_summary_text.done"
	responsesSummaryPartDone  responsesEventKind = "response.reasoning_summary_part.done"
	responsesReasoningDelta   responsesEventKind = "response.reasoning_text.delta"
	responsesReasoningDone    responsesEventKind = "response.reasoning_text.done"
)

type responsesTextProtocol struct {
	item               responsesItemKind
	part               responsesTextKind
	index              string
	added, delta, done responsesEventKind
	closed             responsesEventKind
}

func responsesTextProtocolFor(event responsesEventKind) responsesTextProtocol {
	switch event {
	case responsesSummaryPartAdded, responsesSummaryDelta, responsesSummaryDone, responsesSummaryPartDone:
		return responsesTextProtocol{item: responsesReasoningItem, part: responsesSummaryText, index: "summary_index",
			added: responsesSummaryPartAdded, delta: responsesSummaryDelta, done: responsesSummaryDone, closed: responsesSummaryPartDone}
	case responsesReasoningDelta, responsesReasoningDone:
		return responsesTextProtocol{item: responsesReasoningItem, part: responsesReasoningText, index: "content_index",
			delta: responsesReasoningDelta, done: responsesReasoningDone}
	default:
		return responsesTextProtocol{item: responsesMessageItem, part: responsesOutputText, index: "content_index",
			added: responsesPartAdded, delta: responsesTextDelta, done: responsesTextDone, closed: responsesPartDone}
	}
}

func (b *responsesStreamBatch) transformText(event *sseJSONEvent, kind responsesEventKind, r *responseRestorer) ([]byte, error) {
	invalid := &domain.Error{Code: domain.ErrorCodeInvalidInput}
	protocol := responsesTextProtocolFor(kind)
	key, err := b.channelID(event.object, protocol)
	if err != nil {
		return nil, err
	}
	channel, exists := b.channels[key]
	if kind == protocol.added {
		if exists {
			return nil, invalid
		}
		node, err := responsesPartText(event.object.field("part"), protocol.part)
		if err != nil {
			return nil, err
		}
		if node.value != "" {
			return nil, &domain.Error{Code: domain.ErrorCodeInvalidWireFormat}
		}
	}
	if !exists {
		if protocol.added != "" && kind != protocol.added {
			return nil, invalid
		}
		if len(b.channels) == b.owner.maxChannels {
			return nil, ErrResponsesChannelLimit
		}
		if err := b.reserveBytes(len(key.output), len(key.item), len(key.content)); err != nil {
			return nil, err
		}
		channel = responsesStreamChannel{tail: *newTail(b.owner.resolver)}
	}
	var prefix []byte
	switch kind {
	case protocol.delta:
		node, ok := event.object.field("delta").(*jsonString)
		if !ok || channel.stage != responsesPartOpen {
			return nil, invalid
		}
		text, err := channel.tail.Feed(b.ctx, node.value)
		if err != nil {
			return nil, err
		}
		if err := r.replaceString(node, text); err != nil {
			return nil, err
		}
	case protocol.done:
		node, ok := event.object.field("text").(*jsonString)
		if !ok || channel.stage != responsesPartOpen {
			return nil, invalid
		}
		suffix, err := channel.tail.Finish(b.ctx)
		if err != nil {
			return nil, err
		}
		if suffix != "" {
			prefix, err = b.suffixDelta(event, protocol, key, suffix)
			if err != nil {
				return nil, err
			}
		}
		if err := r.text(node); err != nil {
			return nil, err
		}
		channel.stage = responsesPartClosed
		if protocol.closed != "" {
			channel.stage = responsesPartTextDone
		}
	case protocol.closed:
		if channel.stage != responsesPartTextDone {
			return nil, invalid
		}
		node, err := responsesPartText(event.object.field("part"), protocol.part)
		if err != nil {
			return nil, err
		}
		if err := r.text(node); err != nil {
			return nil, err
		}
		channel.stage = responsesPartClosed
	}
	b.channels[key] = channel
	return prefix, nil
}

func (b *responsesStreamBatch) channelID(object *jsonObject, protocol responsesTextProtocol) (responsesChannelID, error) {
	output, okOutput := nonnegativeJSONIndex(object.field("output_index"))
	content, okContent := nonnegativeJSONIndex(object.field(protocol.index))
	id, okID := nonemptyString(object.field("item_id"))
	item, exists := b.items[responsesOutputIndex(output)]
	if !okOutput || !okContent || !okID || !exists || item.closed || item.kind != protocol.item || item.id != responsesItemID(id) {
		return responsesChannelID{}, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	return responsesChannelID{output: responsesOutputIndex(output), item: responsesItemID(id),
		content: responsesContentIndex(content), kind: protocol.part}, nil
}

func (b *responsesStreamBatch) suffixDelta(event *sseJSONEvent, protocol responsesTextProtocol, key responsesChannelID, suffix string) ([]byte, error) {
	delta := responsesSuffixDelta{Type: protocol.delta, Item: key.item, Output: json.Number(key.output), Delta: suffix}
	if key.kind == responsesSummaryText {
		delta.Summary = json.Number(key.content)
	} else {
		delta.Content = json.Number(key.content)
	}
	if value, present := event.object.fields["logprobs"]; present {
		logprobs, ok := jsonArrayItems(value)
		if !ok || len(logprobs) != 0 {
			return nil, &domain.Error{Code: domain.ErrorCodeInvalidWireFormat}
		}
		empty := make([]json.RawMessage, 0)
		delta.Logprobs = &empty
	}
	sequence, err := b.reserveDeltaSequence(event)
	if err != nil {
		return nil, err
	}
	delta.Sequence = sequence
	return responsesDeltaFrame(event, protocol.delta, delta)
}
