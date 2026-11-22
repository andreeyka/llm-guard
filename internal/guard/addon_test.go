package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"io"
	"llm-guard/internal/config"
	"llm-guard/internal/domain"
	"llm-guard/internal/rulesmgr"
	"llm-guard/internal/state"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func fixtureAddon(t *testing.T) (*Addon, state.History) {
	t.Helper()
	cfg, e := config.Read(strings.NewReader("{}"))
	if e != nil {
		t.Fatal(e)
	}
	cfg.TrustedClient = "tester"
	m, e := rulesmgr.New(t.TempDir(), false)
	if e != nil {
		t.Fatal(e)
	}
	h := state.NewMemoryHistory(time.Hour, time.Now)
	return New(cfg, m, h, domain.SessionKey{}), h
}
func flowFor(path, body string) *proxy.Flow {
	return &proxy.Flow{Request: &proxy.Request{Method: "POST", URL: &url.URL{Scheme: "https", Host: "api.test", Path: path}, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: []byte(body)}}
}
func startTurn(a *Addon, path, body string) *proxy.Flow {
	f := flowFor(path, body)
	a.Requestheaders(f)
	a.Request(f)
	return f
}
func finishJSON(t *testing.T, a *Addon, f *proxy.Flow, body string) string {
	t.Helper()
	f.Response = &proxy.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: []byte(body)}
	a.Response(f)
	r := a.StreamResponseModifier(f, nil)
	if r == nil {
		r = bytes.NewReader(f.Response.Body)
	}
	if f.Response.BodyReader != nil {
		r = f.Response.BodyReader
	}
	b, e := io.ReadAll(r)
	if e != nil {
		t.Fatal(e)
	}
	return string(b)
}
func TestProxyBuffered(t *testing.T) {
	a, _ := fixtureAddon(t)
	f := startTurn(a, "/v1/chat/completions", `{"messages":[{"content":"ada@lab.test"}]}`)
	var b struct{ Messages []struct{ Content string } }
	json.Unmarshal(f.Request.Body, &b)
	token := b.Messages[0].Content
	if len(token) != 25 || token[12] != '@' {
		t.Fatal(token)
	}
	got := finishJSON(t, a, f, `{"choices":[{"message":{"content":"`+token+`"}}]}`)
	if !strings.Contains(got, "ada@lab.test") {
		t.Fatal(got)
	}
}
func TestTransportPass(t *testing.T) {
	a, _ := fixtureAddon(t)
	raw := `{ "items": ["ada@lab.test"] }`
	f := startTurn(a, "/unrelated", raw)
	if string(f.Request.Body) != raw {
		t.Fatal("non-LLM changed")
	}
	for _, enc := range []string{"unsupported", "gzip"} {
		f = flowFor("/v1/responses", raw)
		f.Request.Header.Set("Content-Encoding", enc)
		a.Requestheaders(f)
		a.Request(f)
		if string(f.Request.Body) != raw {
			t.Fatal("pass changed body")
		}
	}
	f = flowFor("/v1/responses", "")
	f.Stream = true
	a.Requestheaders(f)
	src := strings.NewReader("large")
	if r := a.StreamRequestModifier(f, src); r != src {
		t.Fatal("stream altered")
	}
}
func TestServerHistory(t *testing.T) {
	for _, claude := range []bool{false, true} {
		a, h := fixtureAddon(t)
		p := "/v1/responses"
		body := `{"input":"ada@lab.test"}`
		if claude {
			p = "/v1/messages"
			body = `{"thread":{"type":"create"},"messages":[{"content":"ada@lab.test"}]}`
		}
		f := startTurn(a, p, body)
		key := a.scope(f, domain.WireFormatOpenAIResponses)
		if claude {
			key = a.scope(f, domain.WireFormatClaude)
		}
		data := string(f.Request.Body)
		i := strings.Index(data, "~gD")
		if i < 0 {
			t.Fatal(data)
		}
		d := data[i : i+12]
		response := `{"id":"A","status":"completed","output":[]}`
		if claude {
			response = `{"id":"A","type":"message","stop_reason":"end_turn","content":[]}`
		}
		finishJSON(t, a, f, response)
		if _, ok, e := h.Load(context.Background(), key, "A"); e != nil || !ok {
			t.Fatal("missing history", e)
		}
		body = `{"previous_response_id":"A","input":"again"}`
		response = `{"id":"B","status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"` + d + `"}]}]}`
		if claude {
			body = `{"thread":{"type":"continue","previous_message_id":"A"},"messages":[{"content":"again"}]}`
			response = `{"id":"B","stop_reason":"end_turn","content":[{"type":"text","text":"` + d + `"}]}`
		}
		next := startTurn(a, p, body)
		if got := finishJSON(t, a, next, response); !strings.Contains(got, "lab.test") {
			t.Fatal(got)
		}
		if _, ok, _ := h.Load(context.Background(), key, "B"); !ok {
			t.Fatal("empty turn not inherited")
		}
	}
}
func TestInclusiveLimitAndCompressedWire(t *testing.T) {
	for _, enc := range []string{"", "gzip", "br", "deflate", "zstd"} {
		a, _ := fixtureAddon(t)
		body := `{"input":"ada@lab.test"}`
		for _, delta := range []int{-1, 0, 1} {
			b := []byte(body + strings.Repeat(" ", 40+delta))
			a.cfg.MaxBodyBytes = int64(len(body) + 40)
			wire, e := encode(b, enc)
			if e != nil {
				t.Fatal(e)
			}
			f := flowFor("/v1/responses", string(wire))
			f.Request.Header.Set("Content-Encoding", enc)
			a.Requestheaders(f)
			a.Request(f)
			if delta > 0 || int64(len(wire)) > a.cfg.MaxBodyBytes {
				if !bytes.Equal(f.Request.Body, wire) {
					t.Fatal("oversize changed", enc)
				}
				continue
			}
			masked, e := decode(f.Request.Body, enc, 1<<20)
			if e != nil || !bytes.Contains(masked, []byte("~gL")) {
				t.Fatal(enc, string(masked), e)
			}
		}
	}
}
