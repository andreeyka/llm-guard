//go:build acceptance

package acceptance

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
)

const logicalHost = "synthetic-ai.invalid"
const userAddress = "ada@lab.test"
const reviewer = "leo@other.test"
const finalText = "Synthetic search completed."

var mailToken = regexp.MustCompile(`\[dlp:login:[A-Za-z0-9_-]{8}\]@\[dlp:domain:[A-Za-z0-9_-]{8}\]`)

type upstream struct {
	t                                  *testing.T
	mu                                 sync.Mutex
	requests                           int
	peer, owner, peerMarker, namespace string
}

type toolDecl struct {
	Type, Name string
	Tools      []toolDecl
}

type inputItem struct {
	Tools            []toolDecl
	Type, Role, Name string
	CallID           string `json:"call_id"`
	Content          json.RawMessage
	Output           json.RawMessage
}

func (s *upstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Method != http.MethodPost || r.URL.Path != "/v1/responses" || r.Host != logicalHost || r.TLS == nil || r.Header.Get("Authorization") != "Bearer synthetic-test-only" {
		http.Error(w, "unexpected synthetic route", 404)
		s.t.Errorf("unexpected upstream %s %s %s TLS=%t", r.Method, r.Host, r.URL.Path, r.TLS != nil)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<20))
	var req struct {
		Stream bool
		Input  []inputItem
		Tools  []toolDecl
	}
	if err != nil || json.Unmarshal(body, &req) != nil || !req.Stream || strings.Contains(string(body), userAddress) || strings.Contains(string(body), reviewer) {
		http.Error(w, "invalid request", 400)
		s.t.Error("upstream received invalid JSON, plaintext, or a non-stream request")
		return
	}
	s.requests++
	s.peer = r.RemoteAddr
	switch s.requests {
	case 1:
		for _, item := range req.Input {
			if item.Role == "user" && strings.Contains(string(item.Content), "fixture.log") {
				s.owner = mailToken.FindString(string(item.Content))
			}
		}
		available := false
		for _, item := range req.Input {
			if item.Type == "additional_tools" {
				req.Tools = append(req.Tools, item.Tools...)
			}
		}
		for _, tool := range req.Tools {
			if tool.Name == "exec_command" {
				available = true
			}
			if tool.Type == "namespace" {
				for _, inner := range tool.Tools {
					if inner.Name == "exec_command" {
						available = true
						s.namespace = tool.Name
					}
				}
			}
		}
		if s.owner == "" || !available {
			http.Error(w, "expected masked prompt and local tool", 400)
			s.t.Errorf("missing masked prompt or advertised exec_command (tool present=%t)", available)
			return
		}
		s.calls(w)
	case 2:
		for _, item := range req.Input {
			if item.Type == "function_call_output" && item.CallID == "call_search" {
				tokens := mailToken.FindAllString(string(item.Output), -1)
				if len(tokens) == 2 && tokens[0] == s.owner && tokens[1] != s.owner && strings.Contains(string(item.Output), "owner="+s.owner+" reviewer="+tokens[1]) {
					s.peerMarker = tokens[1]
				}
			}
		}
		if s.peerMarker == "" {
			http.Error(w, "missing sanitized tool output", 400)
			s.t.Error("second request lacks the two distinct masked addresses in the rg result")
			return
		}
		s.final(w)
	default:
		http.Error(w, "unexpected additional request", 400)
		s.t.Errorf("received %d requests", s.requests)
	}
}

type obj = map[string]any

// Events use the provider's documented JSON wire fields. The added and done items
// carry cumulative arguments, while the delta events split each address mid-token.
func streamWriter(w http.ResponseWriter) func(string, obj) {
	w.Header().Set("Content-Type", "text/event-stream")
	seq := 0
	return func(kind string, o obj) {
		o["type"] = kind
		o["sequence_number"] = seq
		seq++
		b, err := json.Marshal(o)
		if err != nil {
			panic(err)
		}
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", kind, b)
		w.(http.Flusher).Flush()
	}
}
func responseObject(id, status string, output []obj) obj {
	return obj{"id": id, "object": "response", "created_at": 1700000000, "model": "gpt-5.5", "status": status, "output": output, "usage": obj{"input_tokens": 20, "output_tokens": 12, "total_tokens": 32}}
}
func (s *upstream) calls(w http.ResponseWriter) {
	emit := streamWriter(w)
	emit("response.created", obj{"response": responseObject("resp_synthetic_tool", "in_progress", []obj{})})
	cmds := []string{"./.synthetic-rg -F -- '" + s.owner + "' fixture.log", `printf '%s\n' 'quote "slash\' ` + "'" + s.owner + "'"}
	items := make([]obj, len(cmds))
	args := make([]string, len(cmds))
	cut := make([]int, len(cmds))
	for i, id := range []string{"search", "quote"} {
		b, _ := json.Marshal(obj{"cmd": cmds[i], "login": false})
		args[i] = string(b)
		cut[i] = strings.Index(args[i], s.owner) + 4
		items[i] = obj{"type": "function_call", "id": "fc_" + id, "call_id": "call_" + id, "name": "exec_command", "arguments": "", "status": "in_progress"}
		if s.namespace != "" {
			items[i]["namespace"] = s.namespace
		}
		emit("response.output_item.added", obj{"output_index": i, "item": items[i]})
	}
	for part := 0; part < 2; part++ {
		for i, item := range items {
			text := args[i][:cut[i]]
			if part == 1 {
				text = args[i][cut[i]:]
			}
			emit("response.function_call_arguments.delta", obj{"output_index": i, "item_id": item["id"], "delta": text})
		}
	}
	for i, item := range items {
		item["arguments"] = args[i]
		item["status"] = "completed"
		emit("response.function_call_arguments.done", obj{"output_index": i, "item_id": item["id"], "name": "exec_command", "arguments": args[i]})
		emit("response.output_item.done", obj{"output_index": i, "item": item})
	}
	emit("response.completed", obj{"response": responseObject("resp_synthetic_tool", "completed", items)})
}
func (s *upstream) final(w http.ResponseWriter) {
	emit := streamWriter(w)
	emit("response.created", obj{"response": responseObject("resp_synthetic_final", "in_progress", []obj{})})
	item := obj{"type": "message", "id": "msg_final", "role": "assistant", "status": "in_progress", "content": []obj{}}
	emit("response.output_item.added", obj{"output_index": 0, "item": item})
	part := obj{"type": "output_text", "text": "", "annotations": []string{}}
	emit("response.content_part.added", obj{"output_index": 0, "item_id": "msg_final", "content_index": 0, "part": part})
	emit("response.output_text.delta", obj{"output_index": 0, "item_id": "msg_final", "content_index": 0, "delta": finalText})
	emit("response.output_text.done", obj{"output_index": 0, "item_id": "msg_final", "content_index": 0, "text": finalText})
	part["text"] = finalText
	emit("response.content_part.done", obj{"output_index": 0, "item_id": "msg_final", "content_index": 0, "part": part})
	item["content"] = []obj{part}
	item["status"] = "completed"
	emit("response.output_item.done", obj{"output_index": 0, "item": item})
	emit("response.completed", obj{"response": responseObject("resp_synthetic_final", "completed", []obj{item})})
}
