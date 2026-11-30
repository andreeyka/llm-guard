// Command fakeup is the OpenAI-compatible fake upstream of the CPA stand
// (scripts/e2e.sh). It echoes the last user text and records every request
// body in a log directory so the stand can check what left CPA.
//
//	fakeup <listen-addr> <log-dir>
//
// Text markers: FRAG streams 3-rune deltas in 7-byte writes without a final
// event (03 F2); CUT:<n> drops the last n runes of the echo (so the stream
// can end inside a marker), streams it in 3-rune deltas and closes without a
// final event, recording the exact text sent in sent-NNN.txt; SLOW sends one
// 5-rune delta per 100 ms; RECALL answers with the last other user text
// this API key received (a provider that keeps conversation state per
// account). Credential sk-bad answers 503 (09 G4).
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	seq    atomic.Int64
	mu     sync.Mutex
	recall = map[string]string{} // API key → last non-RECALL user text
)

func lastUser(body []byte) string {
	var r struct {
		Messages []struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
	}
	_ = json.Unmarshal(body, &r)
	for i := len(r.Messages) - 1; i >= 0; i-- {
		m := r.Messages[i]
		if m.Role != "user" {
			continue
		}
		var s string
		if json.Unmarshal(m.Content, &s) == nil {
			return s
		}
		var parts []struct{ Text string }
		_ = json.Unmarshal(m.Content, &parts)
		var b strings.Builder
		for _, p := range parts {
			b.WriteString(p.Text)
		}
		return b.String()
	}
	return ""
}

var respSeq atomic.Int64

func chunk(content string, finish bool) []byte {
	ch := map[string]any{"index": 0, "delta": map[string]any{"content": content}}
	if finish {
		ch = map[string]any{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}
	}
	b, _ := json.Marshal(map[string]any{"id": "chatcmpl-1", "object": "chat.completion.chunk", "created": 1, "model": "echo-model", "choices": []any{ch}})
	return []byte("data: " + string(b) + "\n\n")
}

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: fakeup <addr> <log-dir>")
	}
	logDir := os.Args[2]
	http.HandleFunc("/v1/models", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"echo-model","object":"model"}]}`)
	})
	http.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		id := seq.Add(1)
		_ = os.WriteFile(filepath.Join(logDir, fmt.Sprintf("upstream-%03d.json", id)), body, 0o600)
		key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		_ = os.WriteFile(filepath.Join(logDir, fmt.Sprintf("key-%03d.txt", id)), []byte(key+"\n"), 0o600)
		if key == "sk-bad" {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":{"message":"overloaded","type":"server_error"}}`)
			return
		}
		var meta struct{ Stream bool }
		_ = json.Unmarshal(body, &meta)
		text := lastUser(body)
		mu.Lock()
		if strings.Contains(text, "RECALL") {
			text = "recalled: " + recall[key]
		} else {
			recall[key] = text
		}
		mu.Unlock()
		if !meta.Stream {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"id": fmt.Sprintf("chatcmpl-%d", respSeq.Add(1)), "object": "chat.completion", "created": 1, "model": "echo-model",
				"choices": []any{map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": text}, "finish_reason": "stop"}},
				"usage":   map[string]any{"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}})
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fl, _ := w.(http.Flusher)
		write := func(b []byte) bool {
			if _, err := w.Write(b); err != nil {
				return false
			}
			if fl != nil {
				fl.Flush()
			}
			return true
		}
		rs := []rune(text)
		step, delay := 5, time.Duration(0)
		switch {
		case strings.Contains(text, "FRAG"):
			var all strings.Builder
			for i := 0; i < len(rs); i += 3 {
				all.Write(chunk(string(rs[i:min(i+3, len(rs))]), false))
			}
			raw := all.String()
			for i := 0; i < len(raw); i += 7 {
				if !write([]byte(raw[i:min(i+7, len(raw))])) {
					return
				}
				time.Sleep(time.Millisecond)
			}
			return
		case strings.HasPrefix(text, "CUT:"):
			n, _ := strconv.Atoi(strings.Fields(text[4:])[0])
			sent := string(rs[:max(0, len(rs)-n)])
			_ = os.WriteFile(filepath.Join(logDir, fmt.Sprintf("sent-%03d.txt", id)), []byte(sent), 0o600)
			cut := []rune(sent)
			for i := 0; i < len(cut); i += 3 {
				if !write(chunk(string(cut[i:min(i+3, len(cut))]), false)) {
					return
				}
			}
			return
		case strings.Contains(text, "SLOW"):
			delay = 100 * time.Millisecond
		}
		write(chunk("", false))
		for i := 0; i < len(rs); i += step {
			if !write(chunk(string(rs[i:min(i+step, len(rs))]), false)) {
				return
			}
			time.Sleep(delay)
		}
		write(chunk("", true))
		write([]byte("data: [DONE]\n\n"))
	})
	log.Fatal(http.ListenAndServe(os.Args[1], nil))
}
