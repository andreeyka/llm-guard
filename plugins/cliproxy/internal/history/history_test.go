package history

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/plugins/cliproxy/internal/abi"
	"github.com/andreeyka/llm-guard/plugins/cliproxy/internal/guard"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const secret = "ghp_A1b2C3d4E5A1b2C3d4E5A1b2C3d4E5abcdef"

var markerRE = regexp.MustCompile(`\[dlp:[^\]]+\]`)

func init() { _ = Register() }

// provider answers host.model.execute like a Responses API that quotes the
// markers it received plus the marker of an earlier turn.
type provider struct{ echo string }

func (p *provider) Call(method string, req []byte) ([]byte, error) {
	if method != pluginabi.MethodHostModelExecute {
		return abi.Fail(pluginabi.NewError("unknown_method", method, 501)), errors.New("rc")
	}
	var r struct {
		Body []byte `json:"body"`
	}
	_ = json.Unmarshal(req, &r)
	text := "ok " + strings.Join(markerRE.FindAllString(string(r.Body), -1), " ") + " " + p.echo
	body, _ := json.Marshal(map[string]any{"id": "resp_" + p.idFor(r.Body), "object": "response", "status": "completed",
		"output": []any{map[string]any{"type": "message", "id": "m1", "role": "assistant", "status": "completed",
			"content": []any{map[string]any{"type": "output_text", "text": text, "annotations": []any{}}}}}})
	return abi.OK(pluginapi.HostModelExecutionResponse{StatusCode: 200, Headers: map[string][]string{"Content-Type": {"application/json"}}, Body: body}), nil
}

func (p *provider) idFor(body []byte) string {
	if bytes.Contains(body, []byte("previous_response_id")) {
		return "2"
	}
	return "1"
}

func call(t *testing.T, p *guard.Plugin, method string, req, out any) *pluginabi.Error {
	t.Helper()
	raw, _ := json.Marshal(req)
	var env struct {
		OK     bool             `json:"ok"`
		Result json.RawMessage  `json:"result"`
		Error  *pluginabi.Error `json:"error"`
	}
	if err := json.Unmarshal(p.Call(method, raw), &env); err != nil {
		t.Fatal(err)
	}
	if !env.OK {
		return env.Error
	}
	if out != nil {
		_ = json.Unmarshal(env.Result, out)
	}
	return nil
}

func start(t *testing.T, dir string, host *provider) *guard.Plugin {
	t.Helper()
	p := guard.New(guard.Options{})
	p.SetHost(host)
	cfg := "data_dir: " + dir + "\n" + ruleSets(t) + "history: {store: sqlite, backend: acct-1}\n"
	call(t, p, pluginabi.MethodPluginRegister, map[string]any{"config_yaml": []byte(cfg), "schema_version": 11}, nil)
	if st := p.Status(); !st.Ready || st.History.Store != Name {
		t.Fatalf("not ready: %+v", st)
	}
	return p
}

func turn(t *testing.T, p *guard.Plugin, id string, req map[string]any) (pluginapi.RequestInterceptResponse, []byte) {
	t.Helper()
	md := map[string]any{"request_id": id, "caller_scope": "scope-1", "request_path": "/v1/responses"}
	var before pluginapi.RequestInterceptResponse
	call(t, p, pluginabi.MethodRequestInterceptBefore, map[string]any{"RequestID": id, "SourceFormat": "openai-response",
		"Body": mustJSON(req), "CallerScope": "scope-1", "Metadata": md}, &before)
	if before.Terminate {
		return before, nil
	}
	var resp struct {
		Payload []byte `json:"payload"`
	}
	if perr := call(t, p, pluginabi.MethodExecutorExecute, map[string]any{"Model": "echo", "Format": "openai-response",
		"SourceFormat": "openai-response", "Payload": before.Body, "Metadata": md}, &resp); perr != nil {
		t.Fatalf("execute: %+v", perr)
	}
	call(t, p, pluginabi.MethodRequestComplete, map[string]any{"RequestID": id, "Outcome": "succeeded", "StatusCode": 200, "Metadata": md}, nil)
	deadline := time.Now().Add(5 * time.Second)
	for p.Status().ActiveExchanges != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	return before, resp.Payload
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

// The durable store keeps continuity across a plugin restart.
func TestDurableContinuityAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	host := &provider{}
	p := start(t, dir, host)
	first, payload := turn(t, p, "r1", map[string]any{"model": "echo", "input": "token " + secret + " please"})
	if first.Terminate || bytes.Contains(first.Body, []byte(secret)) || !bytes.Contains(payload, []byte(secret)) {
		t.Fatalf("turn 1: %+v %s", first, payload)
	}
	if !p.Shutdown() {
		t.Fatal("shutdown did not drain")
	}

	host.echo = markerRE.FindString(string(first.Body)) // the provider quotes the earlier marker
	p2 := start(t, dir, host)
	defer p2.Shutdown()
	out, payload := turn(t, p2, "r2", map[string]any{"model": "echo", "input": "again", "previous_response_id": "resp_1"})
	if out.Terminate || !bytes.Contains(payload, []byte(secret)) {
		t.Fatalf("continuation after restart: %+v %s", out, payload)
	}
	db, _ := os.ReadFile(filepath.Join(dir, defaultPath))
	if bytes.Contains(db, []byte(secret)) || bytes.Contains(db, []byte("resp_1")) || bytes.Contains(db, []byte("scope-1")) {
		t.Fatal("plaintext secret, response ID or scope on disk")
	}
}

// Marker, index and storage keys are independent random files (state.md "Ключи").
func TestKeysAreSeparate(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	p := start(t, dir, &provider{})
	turn(t, p, "r1", map[string]any{"model": "echo", "input": "token " + secret})
	p.Shutdown()
	keys := map[string][]byte{}
	for _, name := range []string{"marker.key", indexKeyFile, "history-epoch-1.key"} {
		path := filepath.Join(dir, keyDir, name)
		b, err := os.ReadFile(path)
		st, _ := os.Stat(path)
		if err != nil || len(b) != keySize || st.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v len=%d", name, err, len(b))
		}
		for other, ob := range keys {
			if bytes.Equal(ob, b) {
				t.Fatalf("%s equals %s", name, other)
			}
		}
		keys[name] = b
	}
}

// Rotation: a new epoch becomes current; the old epoch stays readable.
func TestEpochRotation(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	host := &provider{}
	p := start(t, dir, host)
	first, _ := turn(t, p, "r1", map[string]any{"model": "echo", "input": "token " + secret})
	p.Shutdown()

	host.echo = markerRE.FindString(string(first.Body))
	p2 := guard.New(guard.Options{})
	p2.SetHost(host)
	defer p2.Shutdown()
	cfg := "data_dir: " + dir + "\n" + ruleSets(t) + "history: {store: sqlite, backend: acct-1, epoch: \"2\"}\n"
	call(t, p2, pluginabi.MethodPluginRegister, map[string]any{"config_yaml": []byte(cfg), "schema_version": 11}, nil)
	out, payload := turn(t, p2, "r2", map[string]any{"model": "echo", "input": "again", "previous_response_id": "resp_1"})
	if out.Terminate || !bytes.Contains(payload, []byte(secret)) {
		t.Fatalf("old epoch unreadable after rotation: %+v %s", out, payload)
	}
	if _, err := os.Stat(filepath.Join(dir, keyDir, "history-epoch-2.key")); err != nil {
		t.Fatal(err)
	}
}

func TestInvalidHistoryConfigRefuses(t *testing.T) {
	p := guard.New(guard.Options{})
	defer p.Shutdown()
	cfg := "data_dir: " + t.TempDir() + "\n" + ruleSets(t) + "history: {store: sqlite, epoch: \"../x\"}\n"
	call(t, p, pluginabi.MethodPluginRegister, map[string]any{"config_yaml": []byte(cfg), "schema_version": 11}, nil)
	if p.Status().Ready {
		t.Fatal("bad epoch accepted")
	}
}
