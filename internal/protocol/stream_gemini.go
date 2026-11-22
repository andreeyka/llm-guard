package protocol

import (
	"context"
	"llm-guard/internal/domain"
	"llm-guard/internal/payload"

	"errors"
)

// Exact nonnegative JSON integer lexeme, never an array position or float.
type geminiCandidateIndex string

type geminiFinishReason string

const (
	geminiFinishStop      geminiFinishReason = "STOP"
	geminiFinishMaxTokens geminiFinishReason = "MAX_TOKENS"
	geminiFinishSafety    geminiFinishReason = "SAFETY"
)

type geminiStreamChannel struct {
	tail     tail
	finished bool
}

var ErrGeminiChannelLimit = errors.New("Gemini candidate budget exceeded")

// GeminiStream transforms ordered decoded JSON payloads before the pinned
// v8.0.49 Gemini handler adds downstream data: framing. It is neither an SSE
// framer nor a runtime hook. One instance belongs to one request/lease; call
// Feed sequentially and discard it on disconnect. It owns no lease lifecycle.
//
// Only candidates[].content={parts:[{text:string},...],role:"model"} is
// supported. Parts are concatenated per exact candidate.index through the
// shared tail. Tools, media, thought/signature-bearing parts, unknown part
// variants and missing content/parts are explicitly rejected, not rewritten.
// Candidate/root metadata and usage are otherwise byte-identical; usage-only
// candidates:[] neither closes channels nor flushes pending text.
//
// STOP, MAX_TOKENS and SAFETY are the terminal reasons emitted by the pinned
// OpenAI-to-Gemini translator. An incomplete token suffix is emitted literally
// in a new plain text part of that candidate's still-writable terminal payload.
// No frame or index is invented. Other finish reasons require separate policy.
// The pinned translator hardcodes streaming index 0: independent multi-index
// behavior is synthetic qualification, not verified host multi-choice support.
//
// maxCandidates caps all participating candidate records, including tombstones
// preventing index reuse. Empty nonterminal parts allocate no record. Each tail
// retains only a bounded potential token suffix; no text history is retained.
// Input is never mutated. Errors publish no output and commit no channel state.
type GeminiStream struct {
	resolver payload.Resolver

	maxCandidates int
	channels      map[geminiCandidateIndex]geminiStreamChannel
}

func NewGeminiStream(resolver payload.Resolver, maxCandidates int) (*GeminiStream, error) {
	if maxCandidates <= 0 {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	return &GeminiStream{resolver: resolver, maxCandidates: maxCandidates,
		channels: make(map[geminiCandidateIndex]geminiStreamChannel)}, nil
}

type geminiStreamCandidate struct {
	index      geminiCandidateIndex
	texts      []*jsonString
	partsClose int
	terminal   bool
}

func (s *GeminiStream) Feed(ctx context.Context, body []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, ResponseFailure(err)
	}
	candidates, err := parseGeminiStreamCandidates(body)
	if err != nil {
		return nil, err
	}
	// Copy only touched value-only Tails. Parsing validates the entire payload
	// before lookups; draft records and edits remain private until final success.
	draft := make(map[geminiCandidateIndex]geminiStreamChannel, len(candidates))
	created := 0
	editor := responseRestorer{}
	for _, candidate := range candidates {
		channel, exists := s.channels[candidate.index]
		if channel.finished {
			return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
		if len(candidate.texts) == 0 && !candidate.terminal {
			continue
		}
		if !exists {
			if len(s.channels)+created == s.maxCandidates {
				return nil, errors.Join(&domain.Error{Code: domain.ErrorCodeInvalidInput}, ErrGeminiChannelLimit)
			}
			channel.tail = *newTail(s.resolver)
			created++
		}
		for _, node := range candidate.texts {
			text, err := channel.tail.Feed(ctx, node.value)
			if err != nil {
				return nil, ResponseFailure(err)
			}
			if err := editor.replaceString(node, text); err != nil {
				return nil, ResponseFailure(err)
			}
		}
		if candidate.terminal {
			suffix, err := channel.tail.Finish(ctx)
			if err != nil {
				return nil, ResponseFailure(err)
			}
			if suffix != "" {
				literal, err := encodeJSONString(suffix)
				if err != nil {
					return nil, ResponseFailure(err)
				}
				prefix := ""
				if len(candidate.texts) != 0 {
					prefix = ","
				}
				editor.edits = append(editor.edits, domain.BodyEdit{
					Start: candidate.partsClose, End: candidate.partsClose,
					Replacement: prefix + `{"text":` + literal + `}`,
				})
			}
			channel.finished = true
		}
		draft[candidate.index] = channel
	}
	out := body
	if len(editor.edits) != 0 {
		out, err = ApplyBodyEdits(body, editor.edits)
		if err != nil {
			return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, ResponseFailure(err)
	}
	for index, channel := range draft {
		s.channels[index] = channel
	}
	return out, nil
}

func parseGeminiStreamCandidates(body []byte) ([]geminiStreamCandidate, error) {
	invalid := &domain.Error{Code: domain.ErrorCodeInvalidInput}
	unsupported := &domain.Error{Code: domain.ErrorCodeInvalidWireFormat}
	root, err := parseJSONSpans(body)
	if err != nil {
		return nil, invalid
	}
	object, ok := root.(*jsonObject)
	if !ok {
		return nil, invalid
	}
	items, ok := jsonArrayItems(object.field("candidates"))
	if !ok {
		return nil, unsupported
	}
	candidates := make([]geminiStreamCandidate, 0, len(items))
	seen := make(map[geminiCandidateIndex]struct{}, len(items))
	for _, item := range items {
		object, ok := item.(*jsonObject)
		if !ok {
			return nil, invalid
		}
		index, ok := nonnegativeJSONIndex(object.field("index"))
		if !ok {
			return nil, invalid
		}
		candidate := geminiStreamCandidate{index: geminiCandidateIndex(index)}
		if _, duplicate := seen[candidate.index]; duplicate {
			return nil, invalid
		}
		seen[candidate.index] = struct{}{}
		if reason := object.field("finishReason"); reason != nil {
			text, ok := stringValue(reason)
			if !ok || text == "" {
				return nil, invalid
			}
			switch geminiFinishReason(text) {
			case geminiFinishStop, geminiFinishMaxTokens, geminiFinishSafety:
				candidate.terminal = true
			default:
				return nil, unsupported
			}
		}
		content, ok := object.field("content").(*jsonObject)
		if !ok {
			return nil, invalid
		}
		role, ok := stringValue(content.field("role"))
		if !ok {
			return nil, invalid
		}
		if role != "model" || len(content.fields) != 2 {
			return nil, unsupported
		}
		parts, ok := content.field("parts").(*jsonArray)
		if !ok {
			return nil, invalid
		}
		candidate.partsClose = parts.close
		for _, item := range parts.items {
			part, ok := item.(*jsonObject)
			if !ok {
				return nil, invalid
			}
			if len(part.fields) != 1 {
				return nil, unsupported
			}
			node, ok := part.field("text").(*jsonString)
			if !ok {
				return nil, unsupported
			}
			candidate.texts = append(candidate.texts, node)
		}
		candidates = append(candidates, candidate)
	}
	return candidates, nil
}
