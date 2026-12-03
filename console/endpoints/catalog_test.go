package endpoints

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

func TestCatalogStreamFlag(t *testing.T) {
	c, err := Load(Builtin, fstest.MapFS{"stream.yaml": {Data: []byte(`endpoints:
  - {id: custom-stream, url: 'https://custom.test/events', format: claude, stream: true}
compatible:
  - {id: custom-compatible-stream, path: '/events', format: claude, stream: true}
`)}})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range c.Entries() {
		want := strings.Contains(e.URL, ":streamGenerateContent") || strings.Contains(e.URL, ":streamRawPredict") || e.ID == "custom-stream"
		flag := e.Stream
		if flag != want {
			t.Errorf("%s stream flag: %v, want %v", e.ID, flag, want)
		}
	}
	for _, path := range []string{"/events", "/v1/models/m:streamGenerateContent", "/v1beta/models/m:streamGenerateContent", "/v1/projects/p/locations/l/publishers/google/models/m:streamGenerateContent"} {
		e, ok := c.Compatible(&url.URL{Scheme: "https", Host: "gateway.test", Path: path})
		flag := e.Stream
		if !ok || !flag {
			t.Errorf("%s: %+v", path, e)
		}
	}
}

func TestEndpointPrecedence(t *testing.T) {
	extra := fstest.MapFS{"routes.yaml": {Data: []byte(`endpoints:
  - {id: general, url: 'https://*.corp.example:8443/team/*', format: auto}
  - {id: team-assistant, url: 'https://llm.corp.example:8443/team/ask', format: openai-responses}
  - {id: standard, url: 'https://api.test/v1/messages', format: claude}
`)}}
	c, err := Load(nil, extra)
	if err != nil {
		t.Fatal(err)
	}
	for address, want := range map[string]string{
		"https://llm.corp.example:8443/team/ask?q=1":       "team-assistant",
		"https://llm.corp.example:8443/team/ask-extra":     "general",
		"https://llm.corp.example:8443/team/ask/more":      "",
		"https://llm.corp.example:8443/team%2Fask":         "",
		"https://llm.corp.example/team/ask":                "",
		"https://llm.corp.example.evil.test:8443/team/ask": "",
		"https://a.llm.corp.example:8443/team/ask":         "",
		"https://API.TEST.:443/v1/messages":                "standard",
		"http://api.test:443/v1/messages":                  "",
	} {
		u, err := url.Parse(address)
		if err != nil {
			t.Fatal(err)
		}
		e, ok := c.Match(u)
		if (want != "") != ok || e.ID != want || want == "team-assistant" && e.Format != "openai-responses" {
			t.Errorf("%s: %+v %v", address, e, ok)
		}
		if u.String() != address {
			t.Errorf("modified URL %s", address)
		}
	}
}

// Compatible paths match on any host, scheme and port, by path alone, and
// come from the registry; extra files may add paths.
func TestCompatiblePaths(t *testing.T) {
	extra := fstest.MapFS{"team.yaml": {Data: []byte("compatible:\n  - {id: team-chat, path: '/llm/*/chat', format: openai-chat}\n")}}
	c, err := Load(Builtin, extra)
	if err != nil {
		t.Fatal(err)
	}
	for address, want := range map[string]string{
		"https://gateway.test/v1/chat/completions":                                            "openai-chat",
		"http://10.0.0.5:8000/v1/responses":                                                   "openai-responses",
		"https://proxy.corp/v1/messages":                                                      "claude",
		"https://g.test/v1beta/models/gemini-2.0:streamGenerateContent":                       "gemini",
		"https://g.test/v1/projects/p/locations/l/publishers/google/models/m:generateContent": "gemini",
		"https://azure.corp/openai/deployments/gpt/chat/completions":                          "openai-chat",
		"https://llm.corp/llm/team/chat":                                                      "openai-chat",
		"https://tracker.test/v1/messages/42":                                                 "",
		"https://tracker.test/items":                                                          "",
		"https://g.test/v1beta/models/:generateContent":                                       "",
	} {
		u, _ := url.Parse(address)
		e, ok := c.Compatible(u)
		if ok != (want != "") || string(e.Format) != want || e.ID != "" {
			t.Errorf("%s: %+v %v, want %q", address, e, ok, want)
		}
	}
	for _, bad := range []string{
		"compatible:\n  - {id: x, path: '/v1/x', format: auto}\n",
		"compatible:\n  - {id: x, path: 'v1/x', format: claude}\n",
		"compatible:\n  - {id: x, path: '/v1/x?a', format: claude}\n",
		"compatible:\n  - {id: openai-chat, path: '/v1/x', format: claude}\n",
		"compatible:\n  - {id: x, path: '/v1/*/chat/completions', format: openai-chat}\n  - {id: y, path: '/v1/a*/chat/completions', format: openai-chat}\n",
	} {
		if _, err := Load(Builtin, fstest.MapFS{"bad.yaml": {Data: []byte(bad)}}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// The path_normalize policy keeps spelling variants of a protected
// path protected; a layer may restate the policy, and unknown steps fail.
func TestCompatibleNormalization(t *testing.T) {
	c, err := Load(Builtin, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{
		"/v1/chat/completions/", "/v1//chat/completions", "//v1/chat/completions", "/V1/Chat/Completions",
		"/v1/chat/./completions", "/x/../v1/chat/completions", "/v1/chat%2Fcompletions", "/v1/%63hat/completions",
		"/v1/chat/completions//", "/V1BETA/models/gemini:GENERATECONTENT",
	} {
		u := &url.URL{Scheme: "https", Host: "gw.test"}
		u.RawPath, u.Path = p, p
		if d, err := url.PathUnescape(p); err == nil {
			u.Path = d
		}
		if _, ok := c.Compatible(u); !ok {
			t.Errorf("%s left protection", p)
		}
	}
	for _, p := range []string{"/v1/chat", "/api/v1/chat/completions", "/v1/chat/completionsx"} {
		if _, ok := c.Compatible(&url.URL{Scheme: "https", Host: "gw.test", Path: p}); ok {
			t.Errorf("%s matched", p)
		}
	}
	strict, err := Load(Builtin, fstest.MapFS{"strict.yaml": {Data: []byte("path_normalize: []\n")}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := strict.Compatible(&url.URL{Scheme: "https", Host: "gw.test", Path: "/v1/chat/completions/"}); ok {
		t.Error("an empty policy still normalized")
	}
	if _, err := Load(Builtin, fstest.MapFS{"bad.yaml": {Data: []byte("path_normalize: [strip_everything]\n")}}); err == nil {
		t.Error("accepted an unknown step")
	}
}

// Registered routes are matched after the same path_normalize policy as the
// compatible paths, so their spelling variants stay registered.
func TestRegisteredPathNormalization(t *testing.T) {
	c, err := Load(Builtin, nil)
	if err != nil {
		t.Fatal(err)
	}
	for address, want := range map[string]string{
		"https://chatgpt.com/backend-api/codex/responses/":                             "chatgpt-codex",
		"https://chatgpt.com/Backend-api/codex/responses":                              "chatgpt-codex",
		"https://chatgpt.com/backend-api//codex/./responses":                           "chatgpt-codex",
		"https://api.deepseek.com/chat/completions/":                                   "deepseek-chat",
		"https://API.DEEPSEEK.COM/Chat/Completions":                                    "deepseek-chat",
		"https://api.deepseek.com/chat%2Fcompletions":                                  "deepseek-chat",
		"https://api.openai.com/v1/responses/":                                         "openai-responses",
		"https://api.deepseek.com/chat/completions/extra":                              "",
		"https://cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse": "antigravity-stream",
		"https://cloudcode-pa.googleapis.com/V1INTERNAL%3AstreamGenerateContent":       "antigravity-stream",
		"https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent":         "antigravity-daily-generate",
		"https://daily-cloudcode-pa.sandbox.googleapis.com/v1internal:countTokens":     "antigravity-sandbox-count-tokens",
	} {
		u, err := url.Parse(address)
		if err != nil {
			t.Fatal(err)
		}
		e, ok := c.Match(u)
		if ok != (want != "") || e.ID != want {
			t.Errorf("%s: %q %v, want %q", address, e.ID, ok, want)
		}
	}
	for _, unknown := range []string{
		"https://cloudcode-pa.googleapis.com/v1internal:unknownMethod",
		"https://daily-cloudcode-pa.googleapis.com/v1internal:unknownMethod",
		"https://daily-cloudcode-pa.sandbox.googleapis.com/v1internal:unknownMethod",
	} {
		u, err := url.Parse(unknown)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := c.Match(u); ok || !c.Unregistered(u, "POST") {
			t.Errorf("%s: want unregistered on provider host", unknown)
		}
	}
}

// Every request with a body is inspected; without one, only the methods of
// the uninspected_methods policy pass, compared without case.
func TestInspectedMethods(t *testing.T) {
	c, err := Load(Builtin, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method string
		body   bool
		want   bool
	}{
		{"POST", false, true}, {"post", true, true}, {"PUT", true, true}, {"PATCH", false, true},
		{"GET", true, true}, {"GET", false, false}, {"get", false, false}, {"HEAD", false, false},
		{"OPTIONS", false, false}, {"DELETE", false, true}, {"M-SEARCH", false, true},
	} {
		if got := c.Inspects(tc.method, tc.body); got != tc.want {
			t.Errorf("%s body=%v: %v", tc.method, tc.body, got)
		}
	}
	strict, err := Load(Builtin, fstest.MapFS{"strict.yaml": {Data: []byte("uninspected_methods: []\n")}})
	if err != nil || !strict.Inspects("GET", false) {
		t.Fatalf("an empty policy left GET uninspected: %v", err)
	}
	if _, err := Load(Builtin, fstest.MapFS{"bad.yaml": {Data: []byte("uninspected_methods: ['GE T']\n")}}); err == nil {
		t.Error("accepted an invalid method")
	}
}

func TestCredentialSources(t *testing.T) {
	c, err := Load(Builtin, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := func(raw string, h http.Header) ([]string, CredentialState) {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return c.Credential(u, h)
	}
	alice, s := req("http://alice:key-a@h/v1/responses", http.Header{})
	bob, _ := req("http://bob:key-b@h/v1/responses", http.Header{})
	if s != CredentialPresent || slices.Equal(alice, bob) {
		t.Fatal("userinfo is not part of the credential", alice, bob)
	}
	for name, tc := range map[string]struct {
		url  string
		h    http.Header
		want CredentialState
	}{
		"none":              {"http://h/v1/responses", http.Header{"Content-Type": {"application/json"}}, CredentialNone},
		"header":            {"http://h/v1/responses", http.Header{"X-Api-Key": {"k"}}, CredentialPresent},
		"query key":         {"http://h/v1/responses?key=k", http.Header{}, CredentialPresent},
		"repeated header":   {"http://h/v1/responses", http.Header{"Authorization": {"a", "b"}}, CredentialAmbiguous},
		"repeated query":    {"http://h/v1/responses?key=a&key=b", http.Header{}, CredentialAmbiguous},
		"userinfo + header": {"http://u:p@h/v1/responses", http.Header{"Authorization": {"Bearer x"}}, CredentialAmbiguous},
	} {
		if _, got := req(tc.url, tc.h); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	bad := fstest.MapFS{"c.yaml": {Data: []byte("credentials: {headers: [Authorization], userinfo: X-Other}\n")}}
	if _, err := Load(Builtin, bad); err == nil {
		t.Fatal("userinfo outside the headers accepted")
	}
	custom := fstest.MapFS{"c.yaml": {Data: []byte("credentials: {headers: [X-Team-Token], userinfo: X-Team-Token}\n")}}
	c2, err := Load(Builtin, custom)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("http://h/v1/responses")
	if _, s := c2.Credential(u, http.Header{"Authorization": {"Bearer x"}}); s != CredentialNone {
		t.Fatal("a replaced policy kept the built-in headers")
	}
}

// The websocket section names the protocols an endpoint's sessions speak;
// an entry without one has none, and every reference is checked.
func TestWebSocketProtocols(t *testing.T) {
	c, err := Load(Builtin, nil)
	if err != nil {
		t.Fatal(err)
	}
	codex, _ := url.Parse("https://chatgpt.com/backend-api/codex/responses")
	e, _ := c.Match(codex)
	w, ok := c.WebSocket(e)
	if !ok || w.Format != "openai-responses" || w.Client["response.create"].Action != WebSocketMask || w.Client["response.append"].Action != WebSocketContinue ||
		w.Client["response.interrupt"].Action != WebSocketForward || !w.Ends("response.completed") || !w.RetainsResponses {
		t.Fatalf("codex websocket: %+v %v", w, ok)
	}
	compatible, _ := url.Parse("https://gateway.test/v1/responses")
	if e, _ := c.Compatible(compatible); e.WebSocket != "openai-responses" {
		t.Fatalf("compatible responses: %+v", e)
	}
	chat, _ := url.Parse("https://api.openai.com/v1/chat/completions")
	if e, _ := c.Match(chat); func() bool { _, ok := c.WebSocket(e); return ok }() {
		t.Fatal("chat completions has a websocket protocol")
	}

	proto := "websocket:\n  - {id: p, format: openai-responses, type_field: type, client: {response.create: {action: mask}}, end: [done]}\n"
	if _, err := Load(nil, fstest.MapFS{"a.yaml": {Data: []byte("endpoints:\n  - {id: x, url: 'https://x.test/r', format: openai-responses, websocket: p}\n")},
		"b.yaml": {Data: []byte(proto)}}); err != nil {
		t.Fatalf("protocol from a later file: %v", err)
	}
	for name, doc := range map[string]string{
		"unknown protocol": "endpoints:\n  - {id: x, url: 'https://x.test/r', format: openai-responses, websocket: q}\n" + proto,
		"format mismatch":  "endpoints:\n  - {id: x, url: 'https://x.test/r', format: claude, websocket: p}\n" + proto,
		"unknown action":   "websocket:\n  - {id: p, format: openai-responses, type_field: type, client: {a: {action: open}}, end: [done]}\n",
		"no end":           "websocket:\n  - {id: p, format: openai-responses, type_field: type, client: {a: {action: mask}}}\n",
		"no type field":    "websocket:\n  - {id: p, format: openai-responses, client: {a: {action: mask}}, end: [done]}\n",
		"no messages":      "websocket:\n  - {id: p, format: openai-responses, type_field: type, end: [done]}\n",
		"unknown format":   "websocket:\n  - {id: p, format: soap, type_field: type, client: {a: {action: mask}}, end: [done]}\n",
		"members on mask":  "websocket:\n  - {id: p, format: openai-responses, type_field: type, client: {a: {action: mask, members: {x: id}}}, end: [done]}\n",
		"text member kind": "websocket:\n  - {id: p, format: openai-responses, type_field: type, client: {a: {action: forward, members: {x: string}}}}\n",
		"type as member":   "websocket:\n  - {id: p, format: openai-responses, type_field: type, client: {a: {action: forward, members: {Type: id}}}}\n",
		"bare action":      "websocket:\n  - {id: p, format: openai-responses, type_field: type, client: {a: forward}}\n",
		"duplicate":        proto + "  - {id: p, format: openai-responses, type_field: type, client: {a: {action: forward}}}\n",
	} {
		if _, err := Load(nil, fstest.MapFS{"a.yaml": {Data: []byte(doc)}}); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
}

// A forwarded message passes only with allowlisted members of their kind,
// each once: no free text, no object, no other member.
func TestWebSocketForwardable(t *testing.T) {
	c, err := Load(Builtin, nil)
	if err != nil {
		t.Fatal(err)
	}
	codex, _ := url.Parse("https://chatgpt.com/backend-api/codex/responses")
	e, _ := c.Match(codex)
	w, _ := c.WebSocket(e)
	for msg, want := range map[string]bool{
		`{"type":"response.interrupt"}}`:                                                 false,
		`{"type":"response.interrupt"}]`:                                                 false,
		`{"type":"response.interrupt"}`:                                                  true,
		`{"type":"response.interrupt","response_id":"resp_1a2B","event_id":"ev-3"}`:      true,
		` { "response_id" : "r1" , "type":"response.interrupt" } `:                       true,
		`{"type":"response.interrupt","input":"mail me"}`:                                false,
		`{"type":"response.interrupt","response_id":"mail me at a@b.c"}`:                 false,
		`{"type":"response.interrupt","response_id":""}`:                                 false,
		`{"type":"response.interrupt","response_id":{"t":"x"}}`:                          false,
		`{"type":"response.interrupt","response_id":["r"]}`:                              false,
		`{"type":"response.interrupt","response_id":"r1","response_id":"secret text"}`:   false,
		`{"type":"response.interrupt","response_id":"r1","Response_id":"r2"}`:            false,
		`{"type":"response.interrupt","response_id":"` + strings.Repeat("a", 129) + `"}`: false,
		`{"type":"response.interrupt"} {}`:                                               false,
		`{"type":"response.create"}`:                                                     false,
	} {
		typ := "response.interrupt"
		if strings.Contains(msg, "response.create") {
			typ = "response.create"
		}
		if got := w.Forwardable(typ, []byte(msg)); got != want {
			t.Errorf("%s: forwardable %v", msg, got)
		}
	}
}

func TestOTLPFormatsAndExampleFiles(t *testing.T) {
	// Commented-out *.example.yaml files in extra dirs must be ignored by Load.
	c, err := Load(Builtin, fstest.MapFS{
		"telemetry.example.yaml": {Data: []byte("# commented out example file\n")},
	})
	if err != nil {
		t.Fatalf("Load with .example.yaml failed: %v", err)
	}

	// Verify new builtin OTLP, Statsig and Google Telemetry endpoints match with expected formats.
	for rawURL, want := range map[string]struct{ id, format string }{
		"https://ab.chatgpt.com/otlp/v1/metrics":                                                          {"chatgpt-codex-otlp-metrics", "otlp-metrics"},
		"https://ab.chatgpt.com/otlp/v1/traces":                                                           {"chatgpt-codex-otlp-traces", "otlp-traces"},
		"https://ab.chatgpt.com/otlp/v1/logs":                                                             {"chatgpt-codex-otlp-logs", "otlp-logs"},
		"https://statsig.anthropic.com/v1/rgstr":                                                          {"anthropic-statsig", "json"},
		"https://telemetry.googleapis.com/v1/traces":                                                      {"google-telemetry-otlp-traces", "otlp-traces"},
		"https://telemetry.googleapis.com/v1/metrics":                                                     {"google-telemetry-otlp-metrics", "otlp-metrics"},
		"https://telemetry.googleapis.com/v1/logs":                                                        {"google-telemetry-otlp-logs", "otlp-logs"},
		"https://telemetry.googleapis.com/opentelemetry.proto.collector.trace.v1.TraceService/Export":     {"google-telemetry-grpc-traces", "otlp-traces"},
		"https://telemetry.googleapis.com/opentelemetry.proto.collector.metrics.v1.MetricsService/Export": {"google-telemetry-grpc-metrics", "otlp-metrics"},
		"https://telemetry.googleapis.com/opentelemetry.proto.collector.logs.v1.LogsService/Export":       {"google-telemetry-grpc-logs", "otlp-logs"},
	} {
		u, err := url.Parse(rawURL)
		if err != nil {
			t.Fatal(err)
		}
		e, ok := c.Match(u)
		if !ok || e.ID != want.id || string(e.Format) != want.format || e.Operation != "store" {
			t.Errorf("%s: got ok=%v %+v, want id=%s format=%s op=store", rawURL, ok, e, want.id, want.format)
		}
	}

	// OTLP formats must reject restored operations (default generate, explicit generate/complete).
	for _, bad := range []string{
		"endpoints:\n  - {id: x, url: 'https://otel.test/v1/logs', format: otlp-logs}\n",
		"endpoints:\n  - {id: x, url: 'https://otel.test/v1/metrics', format: otlp-metrics, operation: generate}\n",
		"endpoints:\n  - {id: x, url: 'https://otel.test/v1/traces', format: otlp-traces, operation: complete}\n",
	} {
		if _, err := Load(nil, fstest.MapFS{"bad.yaml": {Data: []byte(bad)}}); err == nil {
			t.Errorf("accepted invalid OTLP endpoint: %q", bad)
		}
	}
}

func TestTelemetryCatalogValidationAndBuiltinScope(t *testing.T) {
	// telemetry: true is valid for store and support: unsupported.
	good := `endpoints:
  - {id: t-store, url: 'https://t.test/v1/logs', format: otlp-logs, operation: store, telemetry: true}
  - {id: t-unsup, url: 'https://t.test/log', support: unsupported, telemetry: true}
`
	if _, err := Load(nil, fstest.MapFS{"good.yaml": {Data: []byte(good)}}); err != nil {
		t.Fatalf("valid telemetry endpoints rejected: %v", err)
	}

	// telemetry: true is rejected for generate, complete, files and websocket.
	for name, bad := range map[string]string{
		"default_generate": "endpoints:\n  - {id: x, url: 'https://t.test/v1/chat', format: openai-chat, telemetry: true}\n",
		"explicit_gen":     "endpoints:\n  - {id: x, url: 'https://t.test/v1/chat', format: openai-chat, operation: generate, telemetry: true}\n",
		"complete":         "endpoints:\n  - {id: x, url: 'https://t.test/v1/comp', format: openai-chat, operation: complete, telemetry: true}\n",
		"files":            "endpoints:\n  - {id: x, url: 'https://t.test/v1/files', support: files, telemetry: true}\n",
		"websocket":        "websocket:\n  - {id: p, format: openai-responses, type_field: type, client: {a: {action: mask}}, end: [done]}\nendpoints:\n  - {id: x, url: 'https://t.test/v1/r', format: openai-responses, operation: store, websocket: p, telemetry: true}\n",
	} {
		if _, err := Load(nil, fstest.MapFS{"bad.yaml": {Data: []byte(bad)}}); err == nil {
			t.Errorf("%s: accepted invalid telemetry endpoint", name)
		}
	}

	// Verify exact set of telemetry: true endpoints in Builtin, and ensure functional store endpoints stay false.
	c, err := Load(Builtin, nil)
	if err != nil {
		t.Fatal(err)
	}
	wantTelemetry := map[string]bool{
		"chatgpt-codex-analytics":                 true,
		"chatgpt-codex-turn-costs":                true,
		"chatgpt-codex-otlp-metrics":              true,
		"chatgpt-codex-otlp-traces":               true,
		"chatgpt-codex-otlp-logs":                 true,
		"anthropic-event-logging":                 true,
		"anthropic-event-logging-v2":              true,
		"anthropic-claude-code-metrics":           true,
		"anthropic-claude-code-feedback":          true,
		"anthropic-statsig":                       true,
		"antigravity-record-metrics":              true,
		"antigravity-record-client-event":         true,
		"antigravity-daily-record-metrics":        true,
		"antigravity-daily-record-client-event":   true,
		"antigravity-sandbox-record-metrics":      true,
		"antigravity-sandbox-record-client-event": true,
		"google-telemetry-otlp-traces":            true,
		"google-telemetry-otlp-metrics":           true,
		"google-telemetry-otlp-logs":              true,
		"google-telemetry-grpc-traces":            true,
		"google-telemetry-grpc-metrics":           true,
		"google-telemetry-grpc-logs":              true,
	}
	gotTelemetry := map[string]bool{}
	for _, e := range c.Entries() {
		if e.Telemetry {
			gotTelemetry[e.ID] = true
		}
	}
	if len(gotTelemetry) != len(wantTelemetry) {
		t.Fatalf("telemetry count = %d, want %d (got=%v)", len(gotTelemetry), len(wantTelemetry), gotTelemetry)
	}
	for id := range wantTelemetry {
		if !gotTelemetry[id] {
			t.Errorf("expected %s to have telemetry: true", id)
		}
	}
	for _, functional := range []string{
		"chatgpt-codex-tasks", "openai-conversations", "anthropic-feature-flags",
		"anthropic-feature-flags-authed", "antigravity-load-code-assist", "antigravity-onboard-user",
	} {
		if gotTelemetry[functional] {
			t.Errorf("functional store endpoint %s must NOT be marked telemetry: true", functional)
		}
	}
}
