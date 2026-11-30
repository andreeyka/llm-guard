package protocol

import (
	"errors"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"strconv"
	"strings"
)

func object(v any) *jsonObject { o, _ := v.(*jsonObject); return o }
func items(v any) []any        { a, _ := jsonArrayItems(v); return a }
func str(v any) string         { s, _ := stringValue(v); return s }
func (s *WireStream) inspect(f *heldFrame) error {
	ev := f.event
	o := ev.object
	r := responseRestorer{ctx: s.ctx, resolver: s.resolver, aliases: s.aliases, jsonOutput: s.jsonOutput}
	if ev.kind == "error" || o.field("error") != nil {
		return errors.New("provider stream error")
	}
	var err error
	switch s.format {
	case domain.WireFormatOpenAIChat:
		if ev.kind == "[DONE]" {
			s.terminal = true
			s.closeLanes("")
			return nil
		}
		for _, value := range items(o.field("choices")) {
			c := object(value)
			k, e := idx(c, "index")
			if e != nil {
				return e
			}
			k += "/"
			delta := object(c.field("delta"))
			if e = s.add(k+"text", f, delta.field("content"), false); e != nil {
				return e
			}
			// A legacy completion or FIM chunk carries its text in the choice.
			if e = s.add(k+"completion", f, c.field("text"), false); e != nil {
				return e
			}
			for _, v := range items(delta.field("tool_calls")) {
				call := object(v)
				n, e := idx(call, "index")
				if e != nil {
					return e
				}
				if e = s.add(k+"custom/"+n, f, object(call.field("custom")).field("input"), false); e != nil {
					return e
				}
				if e = s.add(k+"tool/"+n, f, object(call.field("function")).field("arguments"), true); e != nil {
					return e
				}
			}
			if str(c.field("finish_reason")) != "" {
				s.closeLanes(k)
			}
		}
	case domain.WireFormatGemini:
		for i, value := range items(o.field("candidates")) {
			c := object(value)
			k := strconv.Itoa(i)
			if c.field("index") != nil {
				k, err = idx(c, "index")
				if err != nil {
					return err
				}
			}
			for pos, v := range items(object(c.field("content")).field("parts")) {
				part := object(v)
				if part == nil || part.field("thoughtSignature") != nil || part.field("thought_signature") != nil || part.field("thought") == true {
					continue
				}
				if e := s.add(k+"/text", f, part.field("text"), false); e != nil {
					return e
				}
				for _, key := range []string{"functionCall", "function_call", "functionResponse", "function_response"} {
					call := object(part.field(key))
					if call == nil {
						continue
					}
					for _, field := range []string{"args", "response"} {
						if e := r.argumentValues(call.field(field)); e != nil {
							return e
						}
					}
					if e := s.geminiFragments(f, k, pos, call); e != nil {
						return e
					}
				}
			}
			if str(c.field("finishReason")) != "" || str(c.field("finish_reason")) != "" {
				s.terminal = true
				s.closeLanes(k + "/")
			}
		}
	case domain.WireFormatClaude:
		switch ev.kind {
		case "message_start":
			id := str(object(o.field("message")).field("id"))
			if id == "" || s.id != "" || s.terminal {
				return errors.New("conflicting message start")
			}
			s.id = id
		case "message_delta":
			if str(object(o.field("delta")).field("stop_reason")) == "refusal" {
				return errors.New("refusal")
			}
		case "message_stop":
			if s.id == "" {
				return errors.New("missing message start")
			}
			s.closeLanes("")
			s.terminal = true
		case "content_block_start", "content_block_delta", "content_block_stop":
			k, e := idx(o, "index")
			if e != nil {
				return e
			}
			k += "/"
			switch ev.kind {
			case "content_block_stop":
				s.closeLanes(k)
			case "content_block_start":
				b := object(o.field("content_block"))
				switch str(b.field("type")) {
				case "text":
					err = s.add(k+"text", f, b.field("text"), false)
				case "tool_use":
					err = r.argumentValues(b.field("input"))
				}
			case "content_block_delta":
				b := object(o.field("delta"))
				switch str(b.field("type")) {
				case "text_delta":
					err = s.add(k+"text", f, b.field("text"), false)
				case "input_json_delta":
					err = s.add(k+"tool", f, b.field("partial_json"), true)
				}
			}
		}
	case domain.WireFormatOpenAIResponses:
		switch ev.kind {
		case "response.failed", "response.incomplete":
			return errors.New("incomplete provider response")
		case "response.completed":
			resp := object(o.field("response"))
			id := str(resp.field("id"))
			status := str(resp.field("status"))
			if resp == nil || id == "" || status != "" && status != "completed" || s.terminal && s.id != id {
				return errors.New("invalid completion")
			}
			s.closeLanes("")
			s.id = id
			s.terminal = true
			err = r.responses(resp)
		case "response.output_item.added", "response.output_item.done":
			item := object(o.field("item"))
			if ev.kind == "response.output_item.added" && str(item.field("type")) == "function_call" && str(item.field("arguments")) == "" {
				return nil
			}
			if item != nil {
				err = r.responses(&jsonObject{fields: map[string]any{"output": &jsonArray{items: []any{item}}}})
			}
		case "response.content_part.added", "response.content_part.done", "response.reasoning_summary_part.done":
			b := object(o.field("part"))
			switch responsesTextKind(str(b.field("type"))) {
			case responsesOutputText:
				err = r.outputText(b.field("text"))
			case responsesReasoningText, responsesSummaryText:
				err = r.text(b.field("text"))
			}
		default:
			family, op, _ := strings.Cut(strings.TrimPrefix(ev.kind, "response."), ".")
			tool := family == "function_call_arguments"
			custom := family == "custom_tool_call_input"
			outputText := family == "output_text"
			if !tool && !custom && !outputText && family != "reasoning_text" && family != "reasoning_summary_text" {
				return nil
			}
			item := str(o.field("item_id"))
			if item == "" {
				item, err = idx(o, "output_index")
				if err != nil {
					return err
				}
			}
			part := ""
			for _, p := range []string{"content_index", "summary_index"} {
				if o.field(p) != nil {
					part, err = idx(o, p)
					if err != nil {
						return err
					}
				}
			}
			k := family + "/" + item + "/" + part
			switch op {
			case "delta":
				err = s.add(k, f, o.field("delta"), tool || outputText && s.jsonOutput)
			case "done":
				if l := s.lanes[k]; l != nil {
					l.closed = true
				}
				if tool {
					err = r.jsonObjectText(o.field("arguments"))
				} else if custom {
					err = r.text(o.field("input"))
				} else if outputText {
					err = r.outputText(o.field("text"))
				} else {
					err = r.text(o.field("text"))
				}
			}
		}
	}
	for i, e := range r.edits {
		f.record(e, &streamHit{hit: r.hits[i]})
	}
	return err
}

// Vertex GenerateContent identifies each partial string by its JSONPath.
// A call id, when supplied, is stable across frames. Without one the part
// position separates the calls of a candidate.
func (s *WireStream) geminiFragments(f *heldFrame, candidate string, pos int, call *jsonObject) error {
	id := str(call.field("id"))
	key := candidate + "/part/" + strconv.Itoa(pos)
	if id != "" {
		key = candidate + "/id/" + joinPath("", id)
	}
	for _, field := range []string{"partialArgs", "partial_args"} {
		for _, v := range items(call.field(field)) {
			partial := object(v)
			path := str(partial.field("jsonPath"))
			if path == "" {
				path = str(partial.field("json_path"))
			}
			if path == "" {
				return errors.New("missing partial argument path")
			}
			channel := key + joinPath("", path)
			for _, vkey := range []string{"stringValue", "string_value"} {
				if e := s.add(channel, f, partial.field(vkey), false); e != nil {
					return e
				}
			}
			if partial.field("willContinue") != true && partial.field("will_continue") != true {
				if lane := s.lanes[channel]; lane != nil {
					lane.closed = true
				}
			}
		}
	}
	return nil
}
