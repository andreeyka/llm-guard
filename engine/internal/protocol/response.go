package protocol

import (
	"context"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/geocoord"
	"github.com/andreeyka/llm-guard/engine/internal/payload"

	"errors"
	"slices"
	"sort"
	"strconv"
)

// Demask restores text and tool values using the caller's turn-owned pairs.
func Demask(ctx context.Context, body []byte, format domain.WireFormat, resolver payload.Resolver) ([]byte, error) {
	out, _, err := DemaskObserved(ctx, body, format, resolver)
	return out, err
}

func DemaskObserved(ctx context.Context, body []byte, format domain.WireFormat, resolver payload.Resolver) ([]byte, []domain.Occurrence, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, ResponseFailure(err)
	}
	switch format {
	case domain.WireFormatOpenAIChat, domain.WireFormatOpenAIResponses, domain.WireFormatClaude, domain.WireFormatGemini:
	default:
		return nil, nil, &domain.Error{Code: domain.ErrorCodeInvalidWireFormat}
	}
	if len(body) == 0 {
		return body, nil, nil
	}
	root, err := parseJSONSpans(body)
	if err != nil {
		// Never normalize duplicate keys, or expose parser input/diagnostics.
		return nil, nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	object, ok := root.(*jsonObject)
	if !ok {
		return nil, nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	r := responseRestorer{ctx: ctx, resolver: resolver, aliases: payload.ResolverAliases(resolver)}
	switch format {
	case domain.WireFormatOpenAIChat:
		err = r.chat(object)
	case domain.WireFormatOpenAIResponses:
		err = r.responses(object)
	case domain.WireFormatClaude:
		err = r.claude(object)
	case domain.WireFormatGemini:
		err = r.gemini(object)
	}
	if err != nil {
		return nil, nil, ResponseFailure(err)
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, ResponseFailure(err)
	}
	if len(r.edits) == 0 {
		return body, nil, nil
	}
	out, err := ApplyBodyEdits(body, r.edits)
	if err != nil {
		return nil, nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, ResponseFailure(err)
	}
	return out, r.occurrences(), nil
}

// All edits stay private until every selected field and lookup has succeeded.
type responseRestorer struct {
	ctx        context.Context
	resolver   payload.Resolver
	aliases    *payload.AliasMatcher
	jsonOutput bool
	partial    bool // added items may have an empty, unfinished encoded field

	edits []domain.BodyEdit
	hits  []domain.Occurrence
	// Nodes assigned to stream lanes must not also be restored as whole fields.
	skip []*jsonString
}

// Response envelopes select conversation payloads; provider metadata is not
// model text, even when a provider adds new envelope members.
func (r *responseRestorer) walk(format domain.WireFormat, s shape, root *jsonObject) error {
	w := redaction{format: format, restore: r}
	path := ""
	if len(root.names) > 0 {
		path = root.names[0].location.pointer()
	}
	for _, key := range root.keys {
		if h := s[key]; h != nil {
			h(&w, root.fields, path)
		}
	}
	return w.err
}

func (r *responseRestorer) chat(root *jsonObject) error {
	return r.walk(domain.WireFormatOpenAIChat, shape{"choices": listHandler("choices", func(w *redaction, choice *jsonObject, path string) bool {
		w.stringField(choice.fields, "text", joinPath(path, "text"))
		if message := object(choice.field("message")); message != nil {
			messageShape := chatMessageShape
			if message.field("audio") != nil {
				messageShape = extended(messageShape, shape{"audio": objectOf("audio", chatResponseAudioShape)})
			}
			return w.object(messageShape, message, joinPath(path, "message"))
		}
		return false
	})}, root)
}

// Response audio adds a model-generated transcript to the request's audio ID.
var chatResponseAudioShape = shape{
	"id": identifierOf("id"), "data": opaque("data"),
	"expires_at": scalar("expires_at"), "transcript": stringOf("transcript"),
}

func (r *responseRestorer) responses(root *jsonObject) error {
	r.jsonOutput = r.jsonOutput || responsesJSONOutput(root)
	return r.walk(domain.WireFormatOpenAIResponses, shape{"output": listHandler("output", (*redaction).responsesItem)}, root)
}

// Structured output is a response concern; request parts keep their shared shape.
func (r *responseRestorer) partShape(format domain.WireFormat, typ string, base shape) shape {
	if r.jsonOutput && format == domain.WireFormatOpenAIResponses && typ == "output_text" {
		return extended(base, shape{"text": func(w *redaction, m map[string]any, _ string) bool {
			if w.err == nil {
				w.err = r.outputText(m["text"])
			}
			return false
		}})
	}
	return base
}

func (r *responseRestorer) outputText(value any) error {
	switch value.(type) {
	case nil, jsonNull:
		return nil // absent optional text, as in the shared text handler
	}
	if text, ok := stringValue(value); ok && text == "" {
		return nil
	}
	if r.jsonOutput {
		return r.jsonObjectText(value)
	}
	return r.text(value)
}

func (r *responseRestorer) claude(root *jsonObject) error {
	return r.walk(domain.WireFormatClaude, shape{"content": contentOf("content")}, root)
}

func (r *responseRestorer) gemini(root *jsonObject) error {
	s := shape{"candidates": listHandler("candidates", func(w *redaction, candidate *jsonObject, path string) bool {
		if content := object(candidate.field("content")); content != nil {
			return w.object(geminiContent, content, joinPath(path, "content"))
		}
		return false
	})}
	if resp := object(root.field("response")); resp != nil && root.field("candidates") == nil {
		return r.walk(domain.WireFormatGemini, s, resp)
	}
	return r.walk(domain.WireFormatGemini, s, root)
}

func (r *responseRestorer) part(format domain.WireFormat, part *jsonObject, path string) error {
	if part == nil {
		return nil
	}
	w := redaction{format: format, restore: r}
	w.part(part, path)
	return w.err
}

type pairSource interface {
	PairOrigin(domain.Placeholder) (domain.RuleID, domain.EntityType, *domain.Origin)
}

func restoration(resolver payload.Resolver, text, path string, e domain.BodyEdit) domain.Occurrence {
	original, _ := domain.NewSecretText(e.Replacement)
	token := domain.Placeholder(text[e.Start:e.End])
	h := domain.Occurrence{Direction: "response", Path: path, Original: original, Replacement: token, Decoded: span(e.Start, e.End)}
	if source, ok := resolver.(pairSource); ok {
		h.RuleID, h.Type, h.Origin = source.PairOrigin(token)
	}
	return h
}
func span(start, end int) domain.Span {
	return domain.Span{Start: domain.ByteOffset(start), End: domain.ByteOffset(end)}
}

func (r *responseRestorer) occurrences() []domain.Occurrence {
	sort.Slice(r.hits, func(i, j int) bool { return r.hits[i].Source.Start < r.hits[j].Source.Start })
	var shift domain.ByteOffset
	for i := range r.hits {
		o := &r.hits[i]
		o.ID = "r" + strconv.Itoa(i+1)
		o.Result.Start = o.Source.Start + shift
		o.Result.End += o.Result.Start
		shift = o.Result.End - o.Source.End
	}
	return r.hits
}

func (r *responseRestorer) text(value any) error {
	node, ok := value.(*jsonString)
	if !ok {
		return nil
	}
	return r.textAt(node, node.location.pointer())
}

func (r *responseRestorer) textAt(node *jsonString, path string) error {
	if slices.Contains(r.skip, node) {
		return nil
	}
	edits, err := payload.RestoreEditsWithAliases(r.ctx, r.resolver, node.value, "", r.aliases)
	if err != nil {
		return err
	}
	local, err := node.project(edits)
	if err != nil {
		return err
	}
	if len(edits) > 0 {
		for i, e := range edits {
			h := restoration(r.resolver, node.value, path, e)
			h.Source = span(local[i].Start, local[i].End)
			h.Result.End = domain.ByteOffset(len(local[i].Replacement))
			r.hits = append(r.hits, h)
		}
	}
	r.edits = append(r.edits, local...)
	return nil
}

// jsonObjectText decodes only the selected JSON string, splices its string leaves,
// then escapes the resulting text once for its outer JSON string literal.
func (r *responseRestorer) jsonObjectText(value any) error {
	node, ok := value.(*jsonString)
	if !ok {
		return &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	object, err := parseJSONObjectText(node.value)
	if err != nil {
		return err
	}
	inner := responseRestorer{ctx: r.ctx, resolver: r.resolver, aliases: r.aliases}
	if err := inner.argumentValues(object); err != nil {
		return err
	}
	local, err := node.project(inner.edits)
	if err != nil {
		return err
	}
	for i, h := range inner.hits {
		h.Path = node.location.pointer() + h.Path
		h.Source = span(local[i].Start, local[i].End)
		h.Result.End = domain.ByteOffset(len(local[i].Replacement))
		r.hits = append(r.hits, h)
	}
	r.edits = append(r.edits, local...)
	return err
}

func parseJSONObjectText(text string) (*jsonObject, error) {
	value, err := parseJSONSpans([]byte(text))
	object, ok := value.(*jsonObject)
	if err != nil || !ok {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	return object, nil
}

// Argument objects share the request readWhole walk, including mutable keys.
// JSON-looking string leaves remain text, not nested JSON.
func (r *responseRestorer) argumentValues(value any) error {
	if err := r.ctx.Err(); err != nil {
		return err
	}
	w := redaction{restore: r}
	w.readWholeValue(value, "", "")
	return w.err
}

// structure restores a structure that was replaced whole. Its canonical
// rendering is the alias form, whatever spelling the model used.
func (r *responseRestorer) structure(f Field) error {
	key := domain.Placeholder(geocoord.Canonical(f.Text))
	secret, ok, err := r.resolver.Resolve(r.ctx, key)
	if err != nil || !ok {
		return err
	}
	original, ok := f.values(secret.Reveal())
	if !ok {
		return nil
	}
	var rule domain.RuleID
	var kind domain.EntityType
	var origin *domain.Origin
	if source, ok := r.resolver.(pairSource); ok {
		rule, kind, origin = source.PairOrigin(key)
	}
	for i, p := range f.parts {
		value, _ := domain.NewSecretText(original[i])
		alias := p.node.String()
		r.hits = append(r.hits, domain.Occurrence{
			Direction: "response", Path: p.node.location.pointer(), RuleID: rule, Type: kind, Origin: origin,
			Original: value, Replacement: domain.Placeholder(alias), PairKey: key,
			Decoded: span(0, len(alias)), Source: span(p.node.start, p.node.end), Result: span(0, len(original[i])),
		})
		r.edits = append(r.edits, domain.BodyEdit{Start: p.node.start, End: p.node.end, Replacement: original[i]})
	}
	return nil
}

// Resolver/parse errors must never carry arbitrary diagnostics to the caller.
// Preserve the existing typed vocabulary and standard cancellation identity.
func ResponseFailure(err error) error {
	safe := &domain.Error{Code: domain.ErrorCodeSessionUnavailable}
	var typed *domain.Error
	if errors.As(err, &typed) && typed.Code.Validate() == nil {
		safe = typed
	}
	if errors.Is(err, context.Canceled) {
		return errors.Join(safe, context.Canceled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.Join(safe, context.DeadlineExceeded)
	}
	return safe
}
