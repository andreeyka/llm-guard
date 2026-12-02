package detect

import (
	"fmt"
	"github.com/andreeyka/llm-guard/engine/internal/builtin"
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"strings"
	"testing"
	"testing/fstest"
)

func TestStructuredMasking(t *testing.T) {
	e := fixtureEngine(t, "")
	cases := []struct {
		text  string
		parts []string
	}{
		{"ada@node:~/work/acme$ ", []string{"username=ada", "domain_name=node", "path_segment=work", "path_segment=acme"}},
		{"ada@node:/srv/app# ", []string{"username=ada", "domain_name=node", "path_segment=srv", "path_segment=app"}},
		{"node.lab:8443", []string{"domain_name=node.lab", "port=8443"}},
		{"node:8443", nil},
		{"192.0.2.7:443", []string{"ip_address=192.0.2.7", "port=443"}},
		{"[2001:db8::1]:05432", []string{"ip_address=2001:db8::1", "port=05432"}},
		{"mailto:ada@lab.test", []string{"email_local_part=ada", "domain_name=lab.test"}},
		{"https://db.test:8443/sales%2Fwest?access_token=abc&lang=en&access_token=#frag", []string{"domain_name=db.test", "port=8443", "path_segment=sales%2Fwest", "secret=abc", "secret=frag"}},
		{"postgresql://:p%40ss@[2001:db8::1]:05432/sales", []string{"secret=p%40ss", "ip_address=2001:db8::1", "port=05432", "asset_id=sales"}},
		{"host=db.test port=05432 user=ada password='two words' dbname=sales", []string{"domain_name=db.test", "port=05432", "username=ada", "secret=two words", "asset_id=sales"}},
		{"ada:pass@tcp(db.test:3306)/sales", []string{"username=ada", "secret=pass", "domain_name=db.test", "port=3306", "asset_id=sales"}},
		{"ada:p@ss@tcp(db.test:3306)/sales?note=)/", []string{"username=ada", "secret=p@ss", "domain_name=db.test", "port=3306", "asset_id=sales"}},

		{"ada:p@ss@tcp(db.test:mysql)/sales", []string{"username=ada", "secret=p@ss", "domain_name=db.test:mysql", "asset_id=sales"}},

		{"ada:pass@unix(/tmp/db.sock)/sales", []string{"username=ada", "secret=pass", "path_segment=tmp", "path_segment=db.sock", "asset_id=sales"}},
		{"12:34", nil}, {"Иванов  Иван\u00a0Иванович", []string{"person_name=Иванов", "person_name=Иван", "person_name=Иванович"}}, {"DOB: 2000-01-23", []string{"date_of_birth=2000", "date_of_birth=01", "date_of_birth=23"}},
		{"Authorization: Bearer eyJabcdefghijk.abcdefghijk.abcdefghijk", []string{"secret=eyJabcdefghijk", "secret=abcdefghijk", "secret=abcdefghijk"}},
		{"telegram bot token 123456789:" + strings.Repeat("Ab3", 11) + "CD", []string{"secret=123456789", "secret=" + strings.Repeat("Ab3", 11) + "CD"}},
		{"192.0.2.0/24", []string{"ip_address=192.0.2.0", "ip_network=24"}},
	}
	for _, tc := range cases {
		checkParts(t, e, tc.text, tc.parts...)
	}
}

func TestPortPolicyFromFile(t *testing.T) {
	const text = `version: 4
rules:
- id: explicit_host_port
  override: true
  category: PII
  action: enforce
  pattern: '[a-z.]+:[0-9]+'
  layout: {value: $match, format: host_port, fields: {host: {type: domain_name}, port: {type: port, allow: ["443"]}}}
`
	c, err := catalog.LoadLayers(builtin.FS, fstest.MapFS{"port.yaml": &fstest.MapFile{Data: []byte(text)}})
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	checkParts(t, g, "node.lab:443", "domain_name=node.lab")
	checkParts(t, g, "node.lab:8443", "domain_name=node.lab", "port=8443")
	g = fixtureEngine(t, "")
	for _, s := range []string{"12:34", "/src/2048/main", "PS1='\\u@\\h:\\w\\$ '", "2001:db8::1", "main.go:55"} {
		scan, err := g.Detect(t.Context(), s)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range scan.Findings {
			if v.Type == "port" {
				t.Fatal(fmt.Sprintf("%s classified as port", s))
			}
		}
	}
}

func TestPartiallyMaskedComponents(t *testing.T) {
	e := fixtureEngine(t, "")
	const user = "[dlp:user:abc12345]"
	const login = "[dlp:login:abc12345]"
	const host = "[dlp:domain:abc12345]"
	const port = "[dlp:port:abc12345]"
	const ip = "[dlp:ip:abc12345]"
	const secret = "[dlp:secret:abc12345]"
	cases := []struct {
		text string
		want []string
	}{
		{login + "@lab.test", []string{"domain_name=lab.test"}},
		{"ada@" + host, []string{"email_local_part=ada"}},
		{host + ":443", []string{"port=443"}},
		{"node.lab:" + port, []string{"domain_name=node.lab"}},
		{"[" + ip + "]:8443", []string{"port=8443"}},
		{"[2001:db8::1]:" + port, []string{"ip_address=2001:db8::1"}},
		{user + "@node:" + port + ":~/work$ ", []string{"domain_name=node", "path_segment=work"}},
		{"ada@" + host + ":22:/srv# ", []string{"username=ada", "port=22", "path_segment=srv"}},
		{"ada@node:[dlp:port:12345678]:~/work$ ", []string{"username=ada", "domain_name=node", "path_segment=work"}},
		{"https://" + user + ":pass@" + host + ":8443/sales", []string{"secret=pass", "port=8443", "path_segment=sales"}},
		{"https://ada:" + secret + "@[" + ip + "]:" + port + "/sales", []string{"username=ada", "path_segment=sales"}},
		{"postgresql://" + user + ":" + secret + "@" + host + ":" + port + "/sales", []string{"asset_id=sales"}},
		{"https://east." + user + ".ops:pass@db.test", []string{"username=east.", "username=.ops", "secret=pass", "domain_name=db.test"}},
		{user + ":pass@tcp(" + host + ":3306)/sales", []string{"secret=pass", "port=3306", "asset_id=sales"}},
		{"host=" + host + " port=" + port + " user=ada password='two words' dbname=sales", []string{"username=ada", "secret=two words", "asset_id=sales"}},
	}
	for _, tc := range cases {
		checkParts(t, e, tc.text, tc.want...)
	}
}

func TestStructuredMarkerCandidates(t *testing.T) {
	for _, tc := range []struct{ format, text string }{
		{"host_port", "node:[port:abc12345]"},
		{"host_port", "[dlp:no_such_type:abc12345]:80"},
		{"host_port", "[[dlp:ip:abc12345]:80"},
		{"bash_prompt", "[user:abc12345]@node:~/dir$"},
	} {
		if _, ok := splitStructured(catalog.Layout{Format: tc.format}, tc.text); ok {
			t.Errorf("accepted %q as %s", tc.text, tc.format)
		}
	}
}
