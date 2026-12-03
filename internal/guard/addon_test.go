package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/policyctl"
	"github.com/andreeyka/llm-guard/console/policystore"
	"github.com/andreeyka/llm-guard/engine"
	"llm-guard/internal/config"
)

func TestProxyBuffered(t *testing.T) {
	a, _ := fixtureAddon(t)
	f := startTurn(a, "/v1/chat/completions", `{"messages":[{"content":"ada@lab.test"}]}`)
	var b struct{ Messages []struct{ Content string } }
	json.Unmarshal(f.Request.Body, &b)
	token := b.Messages[0].Content
	login := markerIn(t, token, "login")
	host := markerIn(t, token, "domain")
	if token != login+"@"+host || !strings.HasPrefix(login, "[dlp:login:") || !strings.HasPrefix(host, "[dlp:domain:") {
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
		key := a.scope(f.Request, engine.OpenAIResponses, a.catalog)
		if claude {
			key = a.scope(f.Request, engine.Claude, a.catalog)
		}
		d := markerIn(t, string(f.Request.Body), "domain")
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
			wire, e := encode(b, []string{enc})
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
			masked, e := decode(f.Request.Body, []string{enc}, 1<<20)
			if e != nil || !bytes.Contains(masked, []byte("[dlp:login:")) {
				t.Fatal(enc, string(masked), e)
			}
		}
	}
}
func TestStandardStreamingShapes(t *testing.T) {
	a, _ := fixtureAddon(t)
	for _, tc := range []struct{ path, body string }{
		{"/v1/responses", `{"model":"demo","stream":true,"input":[{"role":"user","content":"ada@lab.test"}]}`},
		{"/v1/models/demo:streamGenerateContent", `{"contents":[{"parts":[{"text":"ada@lab.test"}]}]}`},
	} {
		f := startTurn(a, tc.path, tc.body)
		if !bytes.Contains(f.Request.Body, []byte("[dlp:login:")) || bytes.Contains(f.Request.Body, []byte("ada@lab.test")) {
			t.Fatal(tc.path, string(f.Request.Body))
		}
	}
}
func TestClaudeConflictingStart(t *testing.T) {
	a, h := fixtureAddon(t)
	start := func(id string) string {
		return "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"" + id + "\"}}\n\n"
	}
	stop := "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	f := startTurn(a, "/v1/messages", `{"stream":true,"thread":{"type":"create"},"messages":[{"content":"ada@lab.test"}]}`)
	scope := a.scope(f.Request, engine.Claude, a.catalog)
	streamThrough(t, a, f, strings.NewReader(start("A")+stop+start("B")))
	for _, id := range []string{"A", "B"} {
		if _, ok, _ := h.Load(t.Context(), scope, id); ok {
			t.Fatal("unconfirmed message published", id)
		}
	}
}
func TestUnstoredContinuationRenewsOnlyParent(t *testing.T) {
	now := time.Unix(1000, 0)
	h := memoryStore(t, func() time.Time { return now })
	a := newAddon(t, fixtureConfig(t), fixtureRules(t), Services{State: h})
	first := startTurn(a, "/v1/responses", `{"input":"ada@lab.test"}`)
	scope := a.scope(first.Request, engine.OpenAIResponses, a.catalog)
	finishJSON(t, a, first, `{"id":"A","status":"completed","output":[]}`)
	now = now.Add(time.Hour - time.Second)
	next := startTurn(a, "/v1/responses", `{"previous_response_id":"A","store":false,"input":"bob@other.test"}`)
	now = now.Add(2 * time.Second)
	h.Prune()
	finishJSON(t, a, next, `{"id":"B","status":"completed","output":[]}`)
	if _, ok, _ := h.Load(t.Context(), scope, "B"); ok {
		t.Fatal("published store:false ID")
	}
	parent, ok, _ := h.Load(t.Context(), scope, "A")
	if !ok {
		t.Fatal("active parent lost on successful unstored continuation")
	}
	login := markerIn(t, string(next.Request.Body), "login")
	for _, p := range parent.Pairs {
		if p.Marker == login {
			t.Fatal("parent acquired unsaved child's pairs")
		}
	}
}

func TestScopeKeepsCredentialFieldsSeparate(t *testing.T) {
	a, _ := fixtureAddon(t)
	f := flowFor("/v1/responses", "{}")
	// Plain concatenation would make both sets the same string.
	f.Request.Header["Authorization"] = []string{"key"}
	f.Request.Header["X-Api-Key"] = []string{"Authorization"}
	first := a.scope(f.Request, engine.OpenAIResponses, a.catalog)
	f.Request.Header["Authorization"] = []string{"keyheader:X-Api-KeyAuthorization"}
	delete(f.Request.Header, "X-Api-Key")
	if second := a.scope(f.Request, engine.OpenAIResponses, a.catalog); first.Backend == "" || second.Backend == "" || second == first {
		t.Fatal("distinct credential sets shared a scope")
	}
}

func TestUnsuccessfulServerTurnsLeaveHistoryDeadline(t *testing.T) {
	for _, tc := range []struct {
		name, path, first, next, ok, failure string
		format                               engine.Format
		code                                 int
	}{
		{"incomplete", "/v1/responses", `{"input":"ada@lab.test"}`, `{"input":"again","previous_response_id":"A"}`, `{"id":"A","status":"completed","output":[]}`, `{"id":"B","status":"incomplete","output":[]}`, engine.OpenAIResponses, 200},
		{"failed", "/v1/responses", `{"input":"ada@lab.test"}`, `{"input":"again","previous_response_id":"A"}`, `{"id":"A","status":"completed","output":[]}`, `{"id":"B","status":"failed","output":[]}`, engine.OpenAIResponses, 200},
		{"thread_not_found", "/v1/messages", `{"thread":{"type":"create"},"messages":[{"content":"ada@lab.test"}]}`, `{"thread":{"type":"continue","previous_message_id":"A"},"messages":[{"content":"again"}]}`, `{"id":"A","stop_reason":"end_turn","content":[]}`, `{"type":"error","error":{"type":"thread_not_found"}}`, engine.Claude, 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Unix(1000, 0)
			h := memoryStore(t, func() time.Time { return now })
			a := newAddon(t, fixtureConfig(t), fixtureRules(t), Services{State: h})
			first := startTurn(a, tc.path, tc.first)
			scope := a.scope(first.Request, tc.format, a.catalog)
			finishJSON(t, a, first, tc.ok)
			root, exists, _ := h.Load(t.Context(), scope, "A")
			if !exists {
				t.Fatal("missing root")
			}
			now = now.Add(59 * time.Minute)
			next := startTurn(a, tc.path, tc.next)
			if got := respond(t, a, next, tc.code, http.Header{"Content-Type": {"application/json"}}, tc.failure); got != tc.failure {
				t.Fatal("failure changed", got)
			}
			if _, ok, _ := h.Load(t.Context(), scope, "B"); ok {
				t.Fatal("published failed turn")
			}
			now = now.Add(time.Minute)
			if _, ok, _ := h.Load(t.Context(), scope, "A"); ok {
				t.Fatal("failed turn renewed its parent")
			}
			if tc.format == engine.Claude {
				retry := startTurn(a, tc.path, tc.first)
				if !bytes.Equal(first.Request.Body, retry.Request.Body) {
					t.Fatal("full-history replay changed upstream prefix")
				}
				finishJSON(t, a, retry, strings.Replace(tc.ok, `"A"`, `"retry"`, 1))
				fresh, ok, _ := h.Load(t.Context(), scope, "retry")
				if !ok || fresh.ChainID == root.ChainID {
					t.Fatal("retry did not create fresh history")
				}
			}
		})
	}
}

func TestUnsupportedDecision(t *testing.T) {
	rules := fixtureRules(t)
	for _, tc := range []struct {
		name, host, path, body, policy, mode string
		httpCode                             int
		stream                               bool
	}{
		{"block registered invalid", "api.openai.com", "/v1/responses", "{", "block", "mask", 422, false},
		{"pass registered invalid", "api.openai.com", "/v1/responses", "{", "pass", "mask", 0, false},
		{"ignore unrelated", "tracker.test", "/foo", "{", "block", "mask", 0, false},
		// A compatible path is protected before the body is read: JSON of
		// another shape is a format conflict, not ordinary traffic.
		{"conflicting gateway", "gateway.test", "/v1/responses", `{"messages":[]}`, "block", "mask", 422, false},
		{"conflicting gateway pass", "gateway.test", "/v1/responses", `{"messages":[]}`, "pass", "mask", 0, false},
		{"gateway media", "gateway.test", "/v1/chat/completions", "{}", "block", "mask", 422, false},
		{"stream block", "api.openai.com", "/v1/responses", "", "block", "mask", 413, true},
		{"stream pass", "api.openai.com", "/v1/responses", "", "pass", "mask", 0, true},
		{"uninspected observe", "api.openai.com", "/v1/responses", "{", "block", "observe", 422, false},
		{"clean", "api.openai.com", "/v1/responses", `{"input":"fixture"}`, "block", "mask", 0, false},
		{"unsupported operation", "api.cohere.com", "/v2/chat", `{"messages":[{"content":"ada@lab.test"}]}`, "block", "mask", 422, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := flowFor(tc.path, tc.body)
			f.Request.URL.Host = tc.host
			if strings.HasSuffix(tc.name, "media") {
				f.Request.Header.Set("Content-Type", "text/plain")
			}
			a := newAddon(t, fixtureConfig(t, func(c *config.Config) {
				c.Bootstrap.OnUnsupported = tc.policy
				if tc.mode == "observe" {
					c.Bootstrap.Profile = policystore.ProfileAuditOnly
				}
			}), rules, Services{})
			a.Requestheaders(f)
			if tc.stream {
				f.Stream = true
				src := strings.NewReader("oversized")
				if r := a.StreamRequestModifier(f, src); tc.httpCode == 0 && r != src {
					t.Fatal("changed passthrough reader")
				}
			} else {
				a.Request(f)
			}
			if tc.httpCode != 0 && (f.Response == nil || f.Response.StatusCode != tc.httpCode) || tc.httpCode == 0 && f.Response != nil {
				t.Fatalf("want %d, response %+v", tc.httpCode, f.Response)
			}
			if string(f.Request.Body) != tc.body {
				t.Fatal("changed original")
			}
		})
	}
}

func TestUnsupportedKeepsOriginalWire(t *testing.T) {
	a, _ := fixtureAddon(t)
	const plain = `{"input":"ada@lab.test"}`
	zipped, e := encode([]byte(plain+strings.Repeat(" ", 300)), []string{"gzip"})
	if e != nil {
		t.Fatal(e)
	}
	a.cfg.MaxBodyBytes = 256
	for _, tc := range []struct {
		name, media, enc, auth, reason string
		body                           []byte
	}{
		{"signed", "application/json", "", "AWS4-HMAC-SHA256 synthetic", "signed_body", []byte(plain)},
		{"encoding", "application/json", "unsupported", "", "unsupported_encoding", []byte(plain)},
		{"binary", "application/octet-stream", "", "", "unsupported_media_type", []byte{0, 1, 255}},
		{"decoded-limit", "application/json", "gzip", "", "body_limit", zipped},
		{"invalid", "application/json", "", "", "invalid_json", []byte("{")},
	} {
		for _, policy := range []string{"block", "pass"} {
			t.Run(tc.name+"/"+policy, func(t *testing.T) {
				setSecurity(t, a, policy, "")
				f := flowFor("/v1/responses", string(tc.body))
				f.Request.URL.Host = "api.openai.com"
				f.Request.Header.Set("Content-Type", tc.media)
				if tc.enc != "" {
					f.Request.Header.Set("Content-Encoding", tc.enc)
				}
				if tc.auth != "" {
					f.Request.Header.Set("Authorization", tc.auth)
				}
				hdr := f.Request.Header.Clone()
				a.Requestheaders(f)
				defer a.FlowFinished(f, 0, true)
				a.Request(f)
				x := a.flow(f)
				if x == nil || x.reason != tc.reason || x.forwarded {
					t.Fatalf("incorrect decision: %+v", x)
				}
				if !bytes.Equal(tc.body, f.Request.Body) || !reflect.DeepEqual(hdr, f.Request.Header) {
					t.Fatal("original payload or headers changed")
				}
				if (f.Response != nil) != (policy == "block") {
					t.Fatal("local rejection", f.Response)
				}
			})
		}
	}
}

func TestRequestBudgetPassBlock(t *testing.T) {
	rules := fixtureRules(t)
	for _, mode := range []string{"mask", "redact", "observe"} {
		for _, policy := range []string{"pass", "block"} {
			a := newAddon(t, fixtureConfig(t, func(c *config.Config) {
				c.Bootstrap.OnUnsupported = policy
				if mode == "observe" {
					c.Bootstrap.Profile = policystore.ProfileAuditOnly
				}
				c.Work.ScanBytes = config.ScalingLimit{Base: 3, HardCap: 3}
			}), rules, Services{})
			if mode == "redact" {
				ctl := controllerOf(t, a)
				if _, err := ctl.SaveProfile(context.Background(), policyctl.Change{Actor: "test", ExpectedRevision: ctl.Current().Revision}, policystore.Profile{ID: "redact-all", Name: "Redact", Mode: policystore.ModeRedact}); err != nil {
					t.Fatal(err)
				}
				if _, err := ctl.ActivateProfile(context.Background(), policyctl.Change{Actor: "test", ExpectedRevision: ctl.Current().Revision}, "redact-all"); err != nil {
					t.Fatal(err)
				}
			}
			raw := []byte(`{"input":"ada@lab.test"}`)
			wire, e := encode(raw, []string{"gzip"})
			if e != nil {
				t.Fatal(e)
			}
			f := flowFor("/v1/responses", "")
			f.Request.URL.Host = "api.openai.com"
			f.Request.Body = wire
			f.Request.Header.Set("Content-Encoding", "gzip")
			a.Requestheaders(f)
			a.Request(f)
			x := a.flow(f)
			if x == nil || x.forwarded || x.reason != engine.CodeWorkBudget || !bytes.Equal(f.Request.Body, wire) || (f.Response != nil) != (policy == "block") || (f.Response != nil && f.Response.StatusCode != 422) {
				t.Fatalf("%s/%s", mode, policy)
			}
		}
	}
}

func TestProxyRuleEditWaitsForEnginePublication(t *testing.T) {
	a, _ := fixtureAddon(t)
	ctl := controllerOf(t, a)
	before := ctl.Current()
	if err := a.engines.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := ctl.SetRuleAction(context.Background(), policyctl.Change{Actor: "L:test", ExpectedRevision: before.Revision}, []string{"email"}, "disabled", 0); err == nil {
		t.Fatal("closed engine accepted rule edit")
	}
	head, err := ctl.Store().Current(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if ctl.Current() != before || a.bundle() != nil && a.bundle() != before || head.Policy.RuleOverrides["email"].Action == "disabled" {
		t.Fatal("failed publication advanced the policy")
	}
}
