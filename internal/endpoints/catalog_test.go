package endpoints

import (
	"net/url"
	"testing"
	"testing/fstest"
)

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

// The compatible_normalize policy keeps spelling variants of a protected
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
	strict, err := Load(Builtin, fstest.MapFS{"strict.yaml": {Data: []byte("compatible_normalize: []\n")}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := strict.Compatible(&url.URL{Scheme: "https", Host: "gw.test", Path: "/v1/chat/completions/"}); ok {
		t.Error("an empty policy still normalized")
	}
	if _, err := Load(Builtin, fstest.MapFS{"bad.yaml": {Data: []byte("compatible_normalize: [strip_everything]\n")}}); err == nil {
		t.Error("accepted an unknown step")
	}
}
