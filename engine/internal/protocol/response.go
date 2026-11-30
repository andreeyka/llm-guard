package protocol

import (
	"context"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/geocoord"
	"github.com/andreeyka/llm-guard/engine/internal/payload"

	"errors"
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

	edits []domain.BodyEdit
	hits  []domain.Occurrence
}

func (r *responseRestorer) chat(root *jsonObject) error {
	choices, _ := jsonArrayItems(root.field("choices"))
	for _, item := range choices {
		choice, _ := item.(*jsonObject)
		// A legacy completion or FIM answer carries its text in the choice.
		if err := r.text(choice.field("text")); err != nil {
			return err
		}
		message, _ := choice.field("message").(*jsonObject)
		content := message.field("content")
		if err := r.text(content); err != nil {
			return err
		}
		parts, _ := jsonArrayItems(content)
		for _, item := range parts {
			part, _ := item.(*jsonObject)
			if typ, _ := stringValue(part.field("type")); typ == "text" {
				if err := r.text(part.field("text")); err != nil {
					return err
				}
			}
		}
		calls, _ := jsonArrayItems(message.field("tool_calls"))
		for _, item := range calls {
			call, _ := item.(*jsonObject)
			typ, _ := stringValue(call.field("type"))
			if typ == "custom" {
				if err := r.text(object(call.field("custom")).field("input")); err != nil {
					return err
				}
				continue
			}
			if typ != "function" {
				continue
			}
			function, _ := call.field("function").(*jsonObject)
			if err := r.jsonObjectText(function.field("arguments")); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *responseRestorer) responses(root *jsonObject) error {
	r.jsonOutput = r.jsonOutput || responsesJSONOutput(root)
	output, _ := jsonArrayItems(root.field("output"))
	for _, item := range output {
		item, _ := item.(*jsonObject)
		typ, _ := stringValue(item.field("type"))
		switch itemKind(typ, item.field("action")) {
		case responsesMessageItem:
			content, _ := jsonArrayItems(item.field("content"))
			for _, item := range content {
				part, _ := item.(*jsonObject)
				if typ, _ := stringValue(part.field("type")); typ == "output_text" {
					if err := r.outputText(part.field("text")); err != nil {
						return err
					}
				}
			}
		case responsesActionItem:
			if err := visitToolAction(item.field("action"), func(n *jsonString) error { return r.text(n) }); err != nil {
				return err
			}
		case responsesFunctionItem:
			if err := r.jsonObjectText(item.field("arguments")); err != nil {
				return err
			}
		case responsesCustomItem:
			if err := r.text(item.field("input")); err != nil {
				return err
			}
		case responsesReasoningItem:
			if err := restoreResponsesReasoning(r, item); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *responseRestorer) outputText(value any) error {
	if r.jsonOutput && str(value) != "" {
		return r.jsonObjectText(value)
	}
	return r.text(value)
}

func restoreResponsesReasoning(r *responseRestorer, item *jsonObject) error {
	summary, _ := jsonArrayItems(item.field("summary"))
	if err := restoreResponsesParts(r, summary, responsesSummaryText); err != nil {
		return err
	}
	content, _ := jsonArrayItems(item.field("content"))
	return restoreResponsesParts(r, content, responsesReasoningText)
}

func (r *responseRestorer) claude(root *jsonObject) error {
	content, _ := jsonArrayItems(root.field("content"))
	for _, item := range content {
		part, _ := item.(*jsonObject)
		switch typ, _ := stringValue(part.field("type")); typ {
		case "text":
			if err := r.text(part.field("text")); err != nil {
				return err
			}
		case "tool_use":
			input, ok := part.field("input").(*jsonObject)
			if !ok {
				return &domain.Error{Code: domain.ErrorCodeInvalidInput}
			}
			if err := r.argumentValues(input); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *responseRestorer) gemini(root *jsonObject) error {
	candidates, _ := jsonArrayItems(root.field("candidates"))
	for _, item := range candidates {
		candidate, _ := item.(*jsonObject)
		content, _ := candidate.field("content").(*jsonObject)
		parts, _ := jsonArrayItems(content.field("parts"))
		for _, item := range parts {
			part, _ := item.(*jsonObject)
			if err := r.geminiPart(part); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *responseRestorer) geminiPart(part *jsonObject) error {
	if part == nil || part.field("thoughtSignature") != nil || part.field("thought_signature") != nil || part.field("thought") == true {
		return nil
	}
	if err := r.text(part.field("text")); err != nil {
		return err
	}
	for _, key := range []string{"functionCall", "function_call", "functionResponse", "function_response"} {
		call := object(part.field(key))
		for _, field := range []string{"args", "response"} {
			if err := r.argumentValues(call.field(field)); err != nil {
				return err
			}
		}
	}
	return nil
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
	edits, err := payload.RestoreEditsWithAliases(r.ctx, r.resolver, node.value, "", r.aliases)
	if err != nil {
		return err
	}
	local, err := node.project(edits)
	if err != nil {
		return err
	}
	if len(edits) > 0 {
		path := node.location.pointer()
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

// Recursion is confined to a selected tool's argument object. Keys are never
// values, and JSON-looking string leaves are restored as text, not reparsed.
func (r *responseRestorer) argumentValues(value any) error {
	if err := r.ctx.Err(); err != nil {
		return err
	}
	return fieldWalker{text: func(node *jsonString, _ Field) error { return r.text(node) }, structure: r.structure}.walk(value, "", "")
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
