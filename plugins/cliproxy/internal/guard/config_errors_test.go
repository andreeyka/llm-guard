package guard

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// secretValue stands for a secret pasted into the wrong key. yaml.v3 quotes
// the first seven characters of a long mistyped value, so no prefix of that
// length may reach an error.
const secretValue = "s3cr3t-0123456789"

func TestConfigErrorsNameKeysWithoutValues(t *testing.T) {
	dir := t.TempDir()
	cases := []struct{ yaml, want string }{
		{"bootstrap: {provider_credentials: " + secretValue + "}", "config: bootstrap.provider_credentials must be allow or block"},
		{"bootstrap: {group_actions: {contacts: " + secretValue + "}}", "config: bootstrap.group_actions.contacts must be"},
		{"bootstrap: {group_masks: {contacts: " + secretValue + "}}", "config: bootstrap.group_masks.contacts must be"},
		{"bootstrap: {mode: " + secretValue + "}", "config: bootstrap.mode was removed; use bootstrap.group_actions"},
		{"strict: " + secretValue, "config: strict must be"},
		{"journal: {capture: " + secretValue + "}", "config: journal.capture must be"},
		{"limits: {mask_timeout: " + secretValue + "}", "cannot unmarshal !!str into time.Duration"},
		// An explicit tag makes yaml.v3 quote the whole value, not an excerpt.
		{"strict: !!int " + secretValue, "config: yaml: cannot decode !!str as a !!int"},
		{"limits: {max_exchanges: !!float x`" + secretValue + "}", "config: yaml: cannot decode !!str as a !!float"},
		// A value starting with ! is a custom tag, one starting with * an alias.
		{"limits: {max_exchanges: !" + secretValue + " }", "config: line 2: cannot unmarshal a value into int"},
		{"bootstrap: {provider_credentials: *" + secretValue + "}", "config: yaml: unknown anchor referenced"},
		{"bootstrap: &" + secretValue + " {group_actions: *" + secretValue + "}", "config: yaml: anchor value contains itself"},
		{"rulesets: [{id: ghp_" + strings.Repeat("A1b2C3", 6) + ", type: remote, url: 'https://r.example/core.yaml', enabled: true}]", "config: rulesets: invalid rule-set subscription: id must match"},
		{"rulesets: [{id: core, type: " + secretValue + ", enabled: true}]", `config: rulesets: invalid rule-set subscription "core": type must be`},
		{"rulesets: [{id: core, type: remote, url: 'https://r.example/%zz" + secretValue + "', enabled: true}]", "url: is not a valid URL"},
		{"rulesets: [{id: core, type: remote, url: '" + secretValue + "://r.example/core.yaml', enabled: true}]", "url: scheme must be http or https"},
		{"rulesets: [{id: core, type: remote, url: 'https://r.example/core.yaml', token_env: " + secretValue + ", enabled: true}]", "token_env must name the environment variable"},
	}
	for _, tc := range cases {
		_, err := ParseConfig([]byte("data_dir: " + dir + "\n" + tc.yaml + "\n"))
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), secretValue[:7]) || strings.Contains(err.Error(), "A1b2C3") {
			t.Errorf("%s: got %v, want %q without the value", tc.yaml, err, tc.want)
		}
	}
	if _, err := ParseConfig([]byte("data_dir: relative/" + secretValue)); err == nil || err.Error() != "config: data_dir must be a clean absolute path" {
		t.Errorf("data_dir: got %v", err)
	}
}

func TestRemovedKeysAreNotReportedAsIgnored(t *testing.T) {
	c, err := ParseConfig([]byte("data_dir: " + t.TempDir() + "\nmode: observe\nbootstrap: {mode: mask, audit_requird: true}\nmodee: mask\n"))
	if err == nil || !strings.Contains(err.Error(), "config: mode was removed") || !strings.Contains(err.Error(), "config: bootstrap.mode was removed") {
		t.Fatalf("removed keys accepted: %v", err)
	}
	if strings.Join(c.Unknown, ",") != "bootstrap.audit_requird,modee" {
		t.Fatalf("unknown keys %v", c.Unknown)
	}
}

func TestConfigRejectionIsLoggedOnceAndShown(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(previous)
	const hint = "config: bootstrap.mode was removed; use bootstrap.group_actions"
	rejected := func(s Status) bool {
		return len(s.ConfigErrors) == 1 && strings.HasPrefix(s.ConfigErrors[0], hint) &&
			!strings.Contains(strings.Join(s.Warnings, "\n"), "bootstrap.mode")
	}
	loggedOnce := func() bool {
		got := logs.String()
		return strings.Count(got, `"msg":"configuration rejected"`) == 1 && strings.Contains(got, `"fault":"config_invalid"`) && strings.Contains(got, hint)
	}

	// Reconfigure: the previous configuration keeps serving and the status says why the new one was not applied.
	h := newHarness(t, "")
	logs.Reset()
	h.register("bootstrap: {mode: mask}\n")
	if s := h.p.Status(); !s.Ready || h.p.counters.get("reconfigure_rejected:config_invalid") != 1 || !rejected(s) {
		t.Fatalf("rejected reconfigure: %+v", s)
	}
	if !loggedOnce() {
		t.Fatalf("expected one rejection with its reason: %s", logs.String())
	}
	if body := string(h.p.statusEndpoint(t.Context(), pluginapi.ManagementRequest{}).Body); !strings.Contains(body, `"config_errors":["config: bootstrap.mode was removed`) {
		t.Fatalf("status document: %s", body)
	}
	h.register("")
	if s := h.p.Status(); s.ConfigErrors != nil {
		t.Fatalf("an accepted configuration kept old errors: %q", s.ConfigErrors)
	}

	// First registration: nothing to keep, so the plugin refuses traffic.
	fresh := New(Options{Factory: func(context.Context, Config, Resources) (Engine, error) { return &fakeEngine{}, nil }})
	t.Cleanup(func() { fresh.Shutdown() })
	logs.Reset()
	if _, err := fresh.register(t.Context(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + t.TempDir() + "\nbootstrap: {mode: mask}\n")}); err != nil {
		t.Fatal(err)
	}
	if s := fresh.Status(); s.Ready || s.Fault != "config_invalid" || !rejected(s) {
		t.Fatalf("first registration: %+v", s)
	}
	if !loggedOnce() {
		t.Fatalf("expected one rejection with its reason: %s", logs.String())
	}
}
