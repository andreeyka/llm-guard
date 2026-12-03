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
			for _, lane := range chatDeltaLanes {
				if e = s.chatDelta(f, delta, k, lane.path, lane.json); e != nil {
					return e
				}
			}
			// A legacy completion or FIM chunk carries text in the choice.
			if e = s.add(k+"completion", f, c.field("text"), false); e != nil {
				return e
			}
			if str(c.field("finish_reason")) != "" {
				s.closeLanes(k)
			}
		}
	case domain.WireFormatGemini:
		target, basePath := o, "/candidates/"
		if resp := object(o.field("response")); resp != nil {
			if resp.field("error") != nil {
				return errors.New("provider stream error")
			}
			if o.field("candidates") == nil {
				target, basePath = resp, "/response/candidates/"
			}
		}
		for i, value := range items(target.field("candidates")) {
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
				if part == nil || signedPart(s.format, part) {
					continue
				}
				if e := r.lane(s, k+"/text", f, part.field("text"), false); e != nil {
					return e
				}
				for _, key := range []string{"functionCall", "function_call", "functionResponse", "function_response"} {
					call := object(part.field(key))
					if call == nil {
						continue
					}

					if e := s.geminiFragments(&r, f, k, pos, call); e != nil {
						return e
					}
				}
				if e := r.part(domain.WireFormatGemini, part, basePath+strconv.Itoa(i)+"/content/parts/"+strconv.Itoa(pos)); e != nil {
					return e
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
				if str(b.field("type")) == "text" {
					if err = r.lane(s, k+"text", f, b.field("text"), false); err != nil {
						return err
					}
				}
				err = r.part(domain.WireFormatClaude, b, "/content_block")
			case "content_block_delta":
				b := object(o.field("delta"))
				if lane, ok := claudeDeltaLanes[str(b.field("type"))]; ok {
					if lane.value != nil {
						w := redaction{format: s.format, restore: &r}
						lane.value(&w, b.fields, "/delta")
						err = w.err
					} else {
						err = s.add(k+lane.name, f, b.field(lane.member), lane.json)
					}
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
			if item != nil {
				r.partial = ev.kind == "response.output_item.added"
				w := redaction{format: s.format, restore: &r}
				w.responsesItem(item, "/item")
				err = w.err
			}
		case "response.content_part.added", "response.content_part.done", "response.reasoning_summary_part.done":
			b := object(o.field("part"))
			r.partial = ev.kind == "response.content_part.added"
			err = r.part(domain.WireFormatOpenAIResponses, b, "/part")
		default:
			if h := responsesValueEvents[ev.kind]; h != nil {
				w := redaction{format: s.format, restore: &r}
				h(&w, o.fields, "")
				err = w.err
				break
			}
			family, op, _ := strings.Cut(strings.TrimPrefix(ev.kind, "response."), ".")
			lane, known := responsesDeltaFamilies[family]
			if !known {
				return nil
			}
			jsonLane := lane.json || family == "output_text" && s.jsonOutput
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
				// Empty output has no JSON object or marker to hold in a lane.
				if text, ok := stringValue(o.field("delta")); family != "output_text" || !ok || text != "" {
					err = s.add(k, f, o.field("delta"), jsonLane)
				}
			case "done":
				if l := s.lanes[k]; l != nil {
					l.closed = true
				}
				if family == "output_text" {
					err = r.outputText(o.field(lane.done))
				} else if jsonLane {
					err = r.jsonObjectText(o.field(lane.done))
				} else {
					err = r.text(o.field(lane.done))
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
func (s *WireStream) geminiFragments(r *responseRestorer, f *heldFrame, candidate string, pos int, call *jsonObject) error {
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
				if e := r.lane(s, channel, f, partial.field(vkey), false); e != nil {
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

// Delta protocols describe fragments, not whole conversation objects.
var responsesDeltaFamilies = map[string]struct {
	json bool
	done string
}{
	"output_text":                {false, "text"},
	"refusal":                    {false, "refusal"},
	"reasoning_text":             {false, "text"},
	"reasoning_summary_text":     {false, "text"},
	"function_call_arguments":    {true, "arguments"},
	"mcp_call_arguments":         {true, "arguments"},
	"custom_tool_call_input":     {false, "input"},
	"code_interpreter_call_code": {false, "code"},
}

var chatDeltaLanes = []struct {
	path []string
	json bool
}{
	{[]string{"content"}, false},
	{[]string{"refusal"}, false},
	{[]string{"audio", "transcript"}, false},
	{[]string{"function_call", "arguments"}, true},
	{[]string{"tool_calls", "*", "function", "arguments"}, true},
	{[]string{"tool_calls", "*", "custom", "input"}, false},
}

var claudeDeltaLanes = map[string]struct {
	name, member string
	json         bool
	value        partHandler // complete values use shared shapes, not fragment lanes
}{
	"text_delta":       {name: "text", member: "text"},
	"input_json_delta": {name: "tool", member: "partial_json", json: true},
	"citations_delta":  {value: objectOf("citation", citationShape)},
}

// Annotations arrive complete and retain the output_text shape's readWhole
// semantics, including keys and URLs, rather than citationShape's URL syntax.
var responsesValueEvents = map[string]partHandler{
	"response.output_text.annotation.added": readWhole("annotation"),
}

func (s *WireStream) chatDelta(f *heldFrame, value any, key string, path []string, json bool) error {
	if value == nil {
		return nil
	}
	if len(path) == 0 {
		return s.add(key, f, value, json)
	}
	if path[0] == "*" {
		for _, v := range items(value) {
			index, err := idx(object(v), "index")
			if err != nil {
				return err
			}
			if err := s.chatDelta(f, v, key+index+"/", path[1:], json); err != nil {
				return err
			}
		}
		return nil
	}
	child := object(value).field(path[0])
	if child == nil {
		return nil
	}
	return s.chatDelta(f, child, key+path[0]+"/", path[1:], json)
}

// Lane nodes are restored after fragments join; the remaining part uses shapes.
func (r *responseRestorer) lane(s *WireStream, key string, f *heldFrame, value any, json bool) error {
	if node, ok := value.(*jsonString); ok {
		r.skip = append(r.skip, node)
	}
	return s.add(key, f, value, json)
}
