package main

import (
	"bytes"
	stdjson "encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/console/ruleset"
)

func TestRulesetsCommands(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := rulesetsCommand(args, &out, &errOut)
		return code, out.String(), errOut.String()
	}
	seed := filepath.Join(dir, "signing.seed")
	code, pub, errOut := run("keygen", "-o", seed)
	pub = strings.TrimSpace(pub)
	if code != 0 || !strings.HasPrefix(pub, "ed25519:") {
		t.Fatal(code, pub, errOut)
	}
	if info, err := os.Stat(seed); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("seed permissions", info, err)
	}
	if code, _, _ := run("keygen", "-o", seed); code != 1 {
		t.Fatal("keygen overwrote a seed")
	}
	a := ruleset.Artifact{Format: 1, ID: "team", Name: "Team", Version: "1.0.0", Groups: []ruleset.GroupMeta{{ID: "tickets", Title: "Tickets", Category: "PII"}},
		Rules: rawRules{`{"id":"ticket_ref","group":"tickets","category":"PII","action":"enforce","pattern":"TCK-[0-9]{6}","layout":{"value":"$match","parts":[{"hide":{"capture":"$value","type":"asset_id"}}]},"examples":{"match":["TCK-123456"]}}`}.raw()}
	data, err := ruleset.Encode(a)
	if err != nil {
		t.Fatal(err)
	}
	lgr := filepath.Join(dir, "team.lgr")
	if err := os.WriteFile(lgr, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := run("verify", "-public-key", pub, lgr); code != 1 || !strings.Contains(errOut, "signature") {
		t.Fatal("unsigned artifact verified", code, errOut)
	}
	if code, _, errOut := run("sign", "-key", seed, lgr); code != 0 {
		t.Fatal(code, errOut)
	}
	if code, out, errOut := run("verify", "-public-key", pub, lgr); code != 0 || !strings.Contains(out, "ok: team 1.0.0, 1 rules") {
		t.Fatal(code, out, errOut)
	}
	_, other, _ := ruleset.GenerateKeys()
	if code, _, _ := run("verify", "-public-key", other, lgr); code != 1 {
		t.Fatal("another key verified the artifact")
	}

	// list and update against a configuration with the signed local rule-set.
	cfgFile := filepath.Join(dir, "config.yaml")
	cfg := "data_dir: " + filepath.Join(dir, "data") + "\nrulesets:\n  - {id: team, type: local, path: " + lgr + ", public_key: '" + pub + "', enabled: true}\n"
	if err := os.WriteFile(cfgFile, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := run("list", "-config", cfgFile); code != 0 || !strings.Contains(out, "team") || !strings.Contains(out, "configuration") {
		t.Fatal(code, out, errOut)
	}
	if code, out, errOut := run("update", "-config", cfgFile); code != 0 || !strings.Contains(out, "team: up to date (1.0.0)") {
		t.Fatal(code, out, errOut)
	}
	if code, out, errOut := run("status", "-config", cfgFile); code != 0 || !strings.Contains(out, "policy.db revision 1") || !strings.Contains(out, "1.0.0") {
		t.Fatal(code, out, errOut)
	}
	// A local rule-set is read again on every load: a new signed version
	// is current at once.
	a.Version = "1.1.0"
	data, _ = ruleset.Encode(a)
	if err := os.WriteFile(lgr, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := run("sign", "-key", seed, lgr); code != 0 {
		t.Fatal(code, errOut)
	}
	if code, out, errOut := run("update", "-config", cfgFile, "team"); code != 0 || !strings.Contains(out, "team: up to date (1.1.0)") {
		t.Fatal(code, out, errOut)
	}
	if code, _, _ := run("bogus"); code != 2 {
		t.Fatal("unknown subcommand")
	}
}

type rawRules []string

func (j rawRules) raw() []stdjson.RawMessage {
	out := make([]stdjson.RawMessage, len(j))
	for i, s := range j {
		out[i] = stdjson.RawMessage(s)
	}
	return out
}
