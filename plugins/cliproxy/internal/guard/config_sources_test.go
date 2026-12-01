package guard

import "testing"

func TestBundleEnvironmentProxyConfig(t *testing.T) {
	c, err := ParseConfig([]byte("data_dir: " + t.TempDir() + `
rules:
  packs: [{source: a.yaml, insecure_unsigned: true, environment_proxy: true}]
  remote: {source: b.yaml, insecure_unsigned: true, environment_proxy: true, private_network: true}
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Unknown) != 0 || !c.Rules.Packs[0].Location.EnvironmentProxy || c.Rules.Packs[0].Location.PrivateNetwork || !c.Rules.Remote.Location.EnvironmentProxy || !c.Rules.Remote.Location.PrivateNetwork {
		t.Fatalf("rules=%+v unknown=%v", c.Rules, c.Unknown)
	}
}
