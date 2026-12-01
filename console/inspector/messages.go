package inspector

import (
	"encoding/json"
	"strings"

	"github.com/andreeyka/llm-guard/console/journal"
)

const (
	// Account for fixed part metadata as well as text, including empty media parts.
	conversationPartBytes = 32
	maxPartsDepth         = 8
	maxConversationBytes  = 4 * journal.BodyLimit
)

// Message is one conversation turn extracted from a stored request body.
type Message struct {
	Index int    `json:"index"`
	Role  string `json:"role"`
	Parts []Part `json:"parts"`
}

// Part is a displayable piece of a message. Kind is one of text, reasoning,
// tool_call, tool_result, media or other.
type Part struct {
	Kind string `json:"kind"`
	Name string `json:"name,omitempty"`
	Text string `json:"text"`
}

// Conversation is the request body as a list of messages. Complete is false
// when the body or display budget is truncated: preceding messages are kept.
type Conversation struct {
	Messages []Message `json:"messages"`
	Complete bool      `json:"complete"`
}

// ParseConversation extracts messages from OpenAI Chat and Responses, Claude
// and Gemini request bodies. It reads the body as a token stream, so a body
// cut at the journal limit still yields every message that precedes the cut.
func ParseConversation(body string) (Conversation, bool) {
	p := &conversationParser{}
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	t, err := dec.Token()
	complete := err == nil && t == json.Delim('{') && p.fields(dec, 0) == nil
	for i := range p.out {
		p.out[i].Index = i
	}
	if p.out == nil {
		p.out = []Message{}
	}
	return Conversation{Messages: p.out, Complete: complete && !p.truncated}, p.found
}

type conversationParser struct {
	out       []Message
	found     bool
	bytes     int
	truncated bool
}

func (p *conversationParser) add(role string, parts []Part) {
	if p.truncated || len(parts) == 0 {
		return
	}
	if role == "" {
		role = "user"
	}
	msgCost := len(role) + conversationPartBytes
	if msgCost > maxConversationBytes-p.bytes {
		p.truncated = true
		return
	}
	rem := maxConversationBytes - p.bytes - msgCost
	kept := 0
	partsCost := 0
	for _, part := range parts {
		cost := len(part.Kind) + len(part.Name) + len(part.Text) + conversationPartBytes
		if cost > rem-partsCost {
			p.truncated = true
			break
		}
		partsCost += cost
		kept++
	}
	parts = parts[:kept]
	if len(parts) == 0 {
		return
	}
	p.bytes += msgCost + partsCost
	p.out = append(p.out, Message{Role: role, Parts: parts})
}

// fields reads the members of an object whose opening brace was consumed.
func (p *conversationParser) fields(dec *json.Decoder, depth int) error {
	for dec.More() {
		if p.truncated {
			return nil
		}
		t, err := dec.Token()
		if err != nil {
			return err
		}
		key, _ := t.(string)
		switch key {
		case "request":
			// Gemini Code Assist wraps a regular request.
			err = p.nested(dec, depth)
		case "messages", "contents", "input":
			err = p.items(dec)
		case "system", "instructions", "systemInstruction", "system_instruction":
			var v any
			if err = dec.Decode(&v); err == nil {
				p.found = true
				p.add("system", p.parts(v, 0, nil))
			}
		default:
			err = skip(dec)
		}
		if err != nil {
			return err
		}
		if p.truncated {
			return nil
		}
	}
	_, err := dec.Token()
	return err
}

func (p *conversationParser) nested(dec *json.Decoder, depth int) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	switch t {
	case json.Delim('{'):
		if depth == 0 {
			return p.fields(dec, depth+1)
		}
		return skipRest(dec, true)
	case json.Delim('['):
		return skipRest(dec, false)
	}
	return nil
}

// skipRest consumes the remaining members and the closing delimiter of a
// container whose opening delimiter was read.
func skipRest(dec *json.Decoder, object bool) error {
	for dec.More() {
		if object {
			if _, err := dec.Token(); err != nil {
				return err
			}
		}
		if err := skip(dec); err != nil {
			return err
		}
	}
	_, err := dec.Token()
	return err
}

func skip(dec *json.Decoder) error {
	var raw json.RawMessage
	return dec.Decode(&raw)
}

// items decodes a message array one element at a time, keeping each complete
// element when a later one is cut. A plain string is a single user message.
func (p *conversationParser) items(dec *json.Decoder) error {
	if p.truncated {
		return nil
	}
	t, err := dec.Token()
	if err != nil {
		return err
	}
	p.found = true
	if s, ok := t.(string); ok {
		p.add("user", []Part{{Kind: "text", Text: s}})
		return nil
	}
	switch t {
	case json.Delim('{'):
		return skipRest(dec, true)
	case json.Delim('['):
	default:
		return nil
	}
	for dec.More() {
		if p.truncated {
			return nil
		}
		var item any
		if err := dec.Decode(&item); err != nil {
			return err
		}
		if m, ok := item.(map[string]any); ok {
			p.item(m)
		} else {
			p.add("user", p.parts(item, 0, nil))
		}
		if p.truncated {
			return nil
		}
	}
	_, err = dec.Token()
	return err
}

func (p *conversationParser) item(m map[string]any) {
	role, _ := m["role"].(string)
	if role == "model" {
		role = "assistant"
	}
	typ, _ := m["type"].(string)
	switch typ {
	case "function_call", "custom_tool_call", "local_shell_call", "computer_call", "web_search_call", "file_search_call":
		p.add("assistant", []Part{{Kind: "tool_call", Name: str(m["name"], typ), Text: text(first(m, "arguments", "input", "action"))}})
		return
	case "function_call_output", "custom_tool_call_output", "local_shell_call_output", "computer_call_output":
		p.add("tool", []Part{{Kind: "tool_result", Name: str(m["call_id"], ""), Text: text(m["output"])}})
		return
	case "reasoning":
		p.add("assistant", []Part{{Kind: "reasoning", Text: p.joinTexts(m["summary"], 0)}})
		return
	case "", "message":
	default:
		p.add(role, []Part{{Kind: "other", Name: typ, Text: text(m)}})
		return
	}
	var ps []Part
	if c, ok := m["content"]; ok {
		ps = p.parts(c, 0, ps)
	}
	if c, ok := m["parts"]; ok {
		ps = p.parts(c, 0, ps)
	}
	if calls, ok := m["tool_calls"].([]any); ok {
		for _, c := range calls {
			call, _ := c.(map[string]any)
			fn, _ := call["function"].(map[string]any)
			ps = append(ps, Part{Kind: "tool_call", Name: str(fn["name"], ""), Text: text(fn["arguments"])})
		}
	}
	if role == "tool" || role == "function" {
		for i := range ps {
			if ps[i].Kind == "text" {
				ps[i].Kind = "tool_result"
				ps[i].Name = str(m["tool_call_id"], str(m["name"], ""))
			}
		}
	}
	p.add(role, ps)
}

// parts normalizes the content shapes of all supported formats.
func (p *conversationParser) parts(v any, depth int, out []Part) []Part {
	if p.truncated {
		return out
	}
	if depth > maxPartsDepth {
		return append(out, Part{Kind: "other", Text: text(v)})
	}
	switch c := v.(type) {
	case nil:
		return out
	case string:
		if c != "" {
			out = append(out, Part{Kind: "text", Text: c})
		}
	case []any:
		for _, x := range c {
			if p.truncated {
				break
			}
			out = p.parts(x, depth+1, out)
		}
	case map[string]any:
		if ps, ok := c["parts"]; ok {
			return p.parts(ps, depth+1, out)
		}
		out = append(out, p.block(c, depth))
	default:
		out = append(out, Part{Kind: "other", Text: text(v)})
	}
	return out
}

func (p *conversationParser) block(m map[string]any, depth int) Part {
	typ, _ := m["type"].(string)
	switch {
	case typ == "tool_use" || typ == "server_tool_use":
		return Part{Kind: "tool_call", Name: str(m["name"], ""), Text: text(m["input"])}
	case typ == "tool_result":
		return Part{Kind: "tool_result", Name: str(m["tool_use_id"], ""), Text: p.joinTexts(m["content"], depth+1)}
	case typ == "thinking":
		return Part{Kind: "reasoning", Text: str(m["thinking"], "")}
	case m["functionCall"] != nil:
		fc, _ := m["functionCall"].(map[string]any)
		return Part{Kind: "tool_call", Name: str(fc["name"], ""), Text: text(fc["args"])}
	case m["functionResponse"] != nil:
		fr, _ := m["functionResponse"].(map[string]any)
		return Part{Kind: "tool_result", Name: str(fr["name"], ""), Text: text(fr["response"])}
	case m["inlineData"] != nil || m["fileData"] != nil || strings.Contains(typ, "image") || strings.Contains(typ, "file") || typ == "document" || typ == "input_audio":
		return Part{Kind: "media", Name: typ, Text: ""}
	}
	if t, ok := m["text"].(string); ok {
		if m["thought"] == true {
			return Part{Kind: "reasoning", Text: t}
		}
		return Part{Kind: "text", Text: t}
	}
	return Part{Kind: "other", Name: typ, Text: text(m)}
}

func (p *conversationParser) joinTexts(v any, depth int) string {
	var b []string
	for _, p := range p.parts(v, depth, nil) {
		b = append(b, p.Text)
	}
	return strings.Join(b, "\n")
}

func first(m map[string]any, keys ...string) any {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			return v
		}
	}
	return nil
}

func str(v any, fallback string) string {
	if s, ok := v.(string); ok && s != "" {
		return s
	}
	return fallback
}

func text(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	if v == nil {
		return ""
	}
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return ""
	}
	return strings.TrimSuffix(b.String(), "\n")
}
