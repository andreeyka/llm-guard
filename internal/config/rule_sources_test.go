package config

import (
	"strings"
	"testing"
	"time"
)

func TestBundleSourceConfig(t *testing.T) {
	read := func(body string) (Config, error) { return Read(strings.NewReader("rules:\n" + body)) }
	c, err := read("  packs: [{source: a.yaml, insecure_unsigned: true}]\n  remote: {source: team.yaml, insecure_unsigned: true}\n")
	if err != nil || c.Rules.Packs[0].Update != "manual" || time.Duration(c.Rules.Packs[0].Interval) != 6*time.Hour || time.Duration(c.Rules.Remote.Interval) != time.Minute {
		t.Fatal(c.Rules, err)
	}
	for _, body := range []string{
		"  packs: [{source: 'http://example.test/a', insecure_unsigned: true}]",
		"  packs: [{source: 'https://example.test/a', insecure_unsigned: true}]",
		"  packs: [{source: a.yaml}]",
		"  packs: [{source: a.yaml, public_key: broken}]",
		"  packs: [{source: a.yaml, insecure_unsigned: true, interval: 0s}]",
		"  packs: [{source: a.yaml, insecure_unsigned: true, update: other}]",
		"  packs: [{source: a.yaml, insecure_unsigned: true, interval_seconds: 1}]",
		"  remote: {source: r.yaml, insecure_unsigned: true, update: manual}",
		"  packs: [{source: a.yaml, insecure_unsigned: true}, {source: a.yaml, insecure_unsigned: true}]",
	} {
		if _, err := read(body); err == nil {
			t.Errorf("accepted %s", body)
		}
	}
}

func TestBundleEnvironmentProxyConfig(t *testing.T) {
	c, err := Read(strings.NewReader(`rules:
  packs: [{source: a.yaml, insecure_unsigned: true, environment_proxy: true}]
  remote: {source: b.yaml, insecure_unsigned: true, environment_proxy: true, private_network: true}
`))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Rules.Packs[0].Location.EnvironmentProxy || c.Rules.Packs[0].Location.PrivateNetwork || !c.Rules.Remote.Location.EnvironmentProxy || !c.Rules.Remote.Location.PrivateNetwork {
		t.Fatal(c.Rules)
	}
	if _, err := Read(strings.NewReader("rules: {remote: {source: a.yaml, insecure_unsigned: true, environment_proxies: true}}")); err == nil {
		t.Fatal("accepted misspelled proxy field")
	}
}
