package endpoints

import (
	"net/url"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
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

func TestCatalogIPv6AuthoritySpellings(t *testing.T) {
	c, err := Load(nil, fstest.MapFS{"ipv6.yaml": {Data: []byte("endpoints:\n  - {id: ipv6, url: 'https://[::1]:443/custom', format: openai-responses}\n")}})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"[::1]", "[0:0:0:0:0:0:0:1]"} {
		u, _ := url.Parse("https://" + host + "/unlisted")
		if !c.Unregistered(u, "POST") {
			t.Errorf("unregistered operation escaped for %s", host)
		}
	}
}

func TestCatalogMappedIPv4(t *testing.T) {
	c, err := Load(nil, fstest.MapFS{"ipv4.yaml": {Data: []byte("endpoints:\n  - {id: ip, url: 'https://[::ffff:127.0.0.1]:0443/custom', format: openai-responses}\n")}})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"127.0.0.1", "[::ffff:127.0.0.1]"} {
		u, _ := url.Parse("https://" + host + "/custom")
		if e, ok := c.Match(u); !ok || e.ID != "ip" {
			t.Errorf("not matched: %s", host)
		}
		u.Path = "/unlisted"
		if !c.Unregistered(u, "POST") {
			t.Errorf("not protected: %s", host)
		}
	}
}

func TestCatalogRejectsNumericHostAliases(t *testing.T) {
	for _, host := range []string{"127.1", "0x7f.0.0.1", "0177.0.0.1", "2130706433", "1.2.3.04"} {
		_, err := Load(nil, fstest.MapFS{"invalid.yaml": {Data: []byte("endpoints:\n  - {id: ip, url: 'https://" + host + "/custom', format: openai-responses}\n")}})
		if err == nil {
			t.Errorf("accepted numeric alias: %s", host)
		}
	}
}

func TestCatalogRejectsUnicodeHost(t *testing.T) {
	for _, host := range []string{"пример.рф", "*.пример.рф"} {
		_, err := Load(nil, fstest.MapFS{"invalid.yaml": {Data: []byte("endpoints:\n  - {id: unicode, url: 'https://" + host + "/custom', format: openai-responses}\n")}})
		if err == nil || !strings.Contains(err.Error(), "punycode") {
			t.Errorf("Unicode host %s: expected punycode guidance, got %v", host, err)
		}
	}
}
