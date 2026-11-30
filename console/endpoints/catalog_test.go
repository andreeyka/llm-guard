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
