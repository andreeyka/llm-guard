package endpoints

import (
	"net/url"
	"reflect"
	"testing"
)

func TestCatalogSchemesWebSocket(t *testing.T) {
	c, err := Load(Builtin, nil)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://api.openai.com/v1/responses")
	want, ok := c.Match(u)
	if !ok {
		t.Fatal("missing HTTP endpoint")
	}
	for _, target := range []string{"wss://api.openai.com/v1/responses", "wss://api.openai.com:443/v1/responses", "https://api.openai.com:0443/v1/responses", "wss://api.openai.com:00443/v1/responses"} {
		u, _ := url.Parse(target)
		got, ok := c.Match(u)
		if !ok || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %+v, matched %v", target, got, ok)
		}
		u.Path = "/v1/unlisted"
		if !c.Unregistered(u, "GET") {
			t.Errorf("%s: unlisted operation escaped", u)
		}
	}
}
