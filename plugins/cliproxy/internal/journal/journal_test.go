package journal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	console "github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/plugins/cliproxy/internal/abi"
	"github.com/andreeyka/llm-guard/plugins/cliproxy/internal/guard"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const secret = "ghp_A1b2C3d4E5A1b2C3d4E5A1b2C3d4E5abcdef"

var markerRE = regexp.MustCompile(`\[dlp:[^\]]+\]`)

func init() { _ = Register() }

// echo answers host.model.execute with an OpenAI Chat completion quoting
// the markers it received.
type echo struct{}

func (echo) Call(method string, req []byte) ([]byte, error) {
	if method != pluginabi.MethodHostModelExecute {
		return abi.Fail(pluginabi.NewError("unknown_method", method, 501)), errors.New("rc")
	}
	var r struct {
		Body []byte `json:"body"`
	}
	_ = json.Unmarshal(req, &r)
	text := "ok " + strings.Join(markerRE.FindAllString(string(r.Body), -1), " ")
	body, _ := json.Marshal(map[string]any{"object": "chat.completion", "choices": []any{map[string]any{
		"index": 0, "message": map[string]any{"role": "assistant", "content": text}, "finish_reason": "stop"}}})
	return abi.OK(pluginapi.HostModelExecutionResponse{StatusCode: 200, Headers: map[string][]string{"Content-Type": {"application/json"}}, Body: body}), nil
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

func TestConsoleJournalRecordsExchanges(t *testing.T) {
	for _, audit := range []bool{false, true} {
		t.Run(fmt.Sprint(audit), func(t *testing.T) { testEncryptedExchanges(t, audit) })
	}
}
func testEncryptedExchanges(t *testing.T, audit bool) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	p := guard.New(guard.Options{Annotate: Annotate})
	p.SetHost(echo{})
	cfg := "data_dir: " + dir + "\n" + ruleSets(t) + "journal: {store: console, capture: originals, include_finding_values: true, max_body_bytes: 131072, max_findings: 512}\n"
	if audit {
		cfg += "bootstrap: {audit_required: true}\n"
	}
	call(t, p, pluginabi.MethodPluginRegister, map[string]any{"config_yaml": []byte(cfg), "schema_version": 11}, nil)
	if st := p.Status(); !st.Ready || !st.Journal.Open {
		t.Fatalf("journal not open: %+v", st)
	}
	md := map[string]any{"request_id": "r1", "caller_scope": "scope-1", "request_path": "/v1/chat/completions"}
	body, _ := json.Marshal(map[string]any{"model": "echo", "messages": []any{map[string]any{"role": "user", "content": "token " + secret}}})
	var before pluginapi.RequestInterceptResponse
	call(t, p, pluginabi.MethodRequestInterceptBefore, map[string]any{"RequestID": "r1", "SourceFormat": "openai",
		"Body": body, "CallerScope": "scope-1", "Metadata": md}, &before)
	if before.Terminate {
		t.Fatalf("%s", before.ResponseBody)
	}
	if perr := call(t, p, pluginabi.MethodExecutorExecute, map[string]any{"Model": "echo", "Format": "openai",
		"SourceFormat": "openai", "Payload": before.Body, "Metadata": md}, nil); perr != nil {
		t.Fatal(perr)
	}
	call(t, p, pluginabi.MethodRequestComplete, map[string]any{"RequestID": "r1", "Outcome": "succeeded", "StatusCode": 200, "Metadata": md}, nil)
	if !p.Shutdown() {
		t.Fatal("shutdown did not drain")
	}

	store, err := console.Open(filepath.Join(dir, "journal"), 24*time.Hour, time.Now, console.FileKeys{Dir: filepath.Join(dir, "keys", "journal"), Epoch: "1"})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	page, err := store.Flows(context.Background(), console.FlowQuery{Limit: 10})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("flows: %+v %v", page, err)
	}
	r := page.Items[0]
	full, e := store.Flow(console.WithOriginals(context.Background()), r.ID)
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(full.OriginalRequest.Text, secret) || len(full.Hits) == 0 || full.Hits[0].Original == "" {
		t.Fatalf("original capture did not roundtrip: request=%q hits=%+v", full.OriginalRequest.Text, full.Hits)
	}
	if r.Endpoint != "openai-chat" || r.Format != "openai-chat" || r.Status != "masked" || r.MaskStyle != "classic" || r.Partial || r.RequestFindings == nil || *r.RequestFindings == 0 || r.Started.IsZero() {
		t.Fatalf("record: %+v", r)
	}
	if yaml, e := store.RuleVersion(console.WithOriginals(context.Background()), full.Hits[0].RuleID, r.Revision); e != nil || yaml == "" {
		t.Fatalf("rule version not stored: %q %v", yaml, e)
	}
	for _, suffix := range []string{"", "-wal"} {
		db, e := os.ReadFile(filepath.Join(dir, "journal", "journal.db") + suffix)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			t.Fatal(e)
		}
		if bytes.Contains(db, []byte(secret)) {
			t.Fatal("plugin stored plaintext", suffix)
		}
	}
}

func TestJournalUnavailableKeepsTrafficUnlessAudit(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "journal"), []byte("not a dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := guard.New(guard.Options{Annotate: Annotate})
	defer p.Shutdown()
	call(t, p, pluginabi.MethodPluginRegister, map[string]any{"config_yaml": []byte("data_dir: " + dir + "\n" + ruleSets(t) + "journal: {store: console}\n"), "schema_version": 11}, nil)
	if st := p.Status(); !st.Ready || st.Journal.Open || st.Journal.Fault != "journal_unavailable" {
		t.Fatalf("%+v", st.Journal)
	}
	// bootstrap.audit_required seeds a new policy.db only: a fresh data_dir.
	fresh := t.TempDir()
	if err := os.Chmod(fresh, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fresh, "journal"), []byte("not a dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	q := guard.New(guard.Options{Annotate: Annotate})
	defer q.Shutdown()
	call(t, q, pluginabi.MethodPluginRegister, map[string]any{"config_yaml": []byte("data_dir: " + fresh + "\n" + ruleSets(t) + "journal: {store: console}\nbootstrap: {audit_required: true}\n"), "schema_version": 11}, nil)
	if q.Status().Ready {
		t.Fatal("audit_required without a journal must refuse traffic")
	}
}

// Audit with the console journal: each event is committed before the
// exchange continues, so the record is in the database as soon as the
// request hook answered — no shutdown, no background flush.
func TestAuditIsDurableOnReturn(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	p := guard.New(guard.Options{Annotate: Annotate})
	p.SetHost(echo{})
	defer p.Shutdown()
	cfg := "data_dir: " + dir + "\n" + ruleSets(t) + "journal: {store: console}\nbootstrap: {audit_required: true}\n"
	call(t, p, pluginabi.MethodPluginRegister, map[string]any{"config_yaml": []byte(cfg), "schema_version": 11}, nil)
	if st := p.Status(); !st.Ready || !st.Events.Audit {
		t.Fatalf("%+v", st)
	}
	md := map[string]any{"request_id": "a1", "caller_scope": "scope-1", "request_path": "/v1/chat/completions"}
	body, _ := json.Marshal(map[string]any{"model": "echo", "messages": []any{map[string]any{"role": "user", "content": "token " + secret}}})
	var before pluginapi.RequestInterceptResponse
	call(t, p, pluginabi.MethodRequestInterceptBefore, map[string]any{"RequestID": "a1", "SourceFormat": "openai",
		"Body": body, "CallerScope": "scope-1", "Metadata": md}, &before)
	if before.Terminate {
		t.Fatalf("%s", before.ResponseBody)
	}
	store, err := console.Open(filepath.Join(dir, "journal"), 24*time.Hour, time.Now, console.FileKeys{Dir: filepath.Join(dir, "keys", "journal"), Epoch: "1"})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	page, err := store.Flows(context.Background(), console.FlowQuery{Limit: 10})
	if err != nil || len(page.Items) != 1 || page.Items[0].RequestFindings == nil {
		t.Fatalf("request event not durable on return: %+v %v", page, err)
	}
	call(t, p, pluginabi.MethodRequestComplete, map[string]any{"RequestID": "a1", "Outcome": "rejected", "Metadata": md}, nil)
}

func TestJournalKeyDirectoryConfiguration(t *testing.T) {
	for _, configured := range []string{"", "vault/journal"} {
		t.Run(configured, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			j, err := Open(context.Background(), guard.JournalSpec{DataDir: dir, Config: guard.JournalConfig{Dir: "journal", TTL: time.Hour, KeyDir: configured}})
			if err != nil {
				t.Fatal(err)
			}
			defer j.Close()
			want := configured
			if want == "" {
				want = "keys/journal"
			}
			st, err := os.Stat(filepath.Join(dir, want, "journal-1.key"))
			if err != nil || st.Mode().Perm() != 0600 {
				t.Fatal(st, err)
			}
			entries, err := os.ReadDir(filepath.Join(dir, "journal"))
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if strings.Contains(entry.Name(), "key") {
					t.Fatal("key inside journal")
				}
			}
		})
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if j, err := Open(context.Background(), guard.JournalSpec{DataDir: dir, Config: guard.JournalConfig{Dir: "journal", TTL: time.Hour, KeyDir: "journal/vault"}}); err == nil {
		j.Close()
		t.Fatal("nested key directory accepted")
	}
}

func TestDefaultMetadataJournalKeepsFindingsStatusesAndNoPlaintext(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	p := guard.New(guard.Options{Annotate: Annotate})
	p.SetHost(echo{})
	call(t, p, pluginabi.MethodPluginRegister, map[string]any{"config_yaml": []byte("data_dir: " + dir + "\n" + ruleSets(t) + "journal: {store: console}\n"), "schema_version": 11}, nil)

	run := func(id, content string) pluginapi.RequestInterceptResponse {
		md := map[string]any{"request_id": id, "caller_scope": "scope-1", "request_path": "/v1/chat/completions"}
		var body []byte
		if content == "INVALID" {
			body = []byte("{not-json")
		} else {
			body, _ = json.Marshal(map[string]any{"model": "echo", "messages": []any{map[string]any{"role": "user", "content": content}}})
		}
		var before pluginapi.RequestInterceptResponse
		call(t, p, pluginabi.MethodRequestInterceptBefore, map[string]any{"RequestID": id, "SourceFormat": "openai",
			"Body": body, "CallerScope": "scope-1", "Metadata": md}, &before)
		if !before.Terminate {
			if perr := call(t, p, pluginabi.MethodExecutorExecute, map[string]any{"Model": "echo", "Format": "openai",
				"SourceFormat": "openai", "Payload": before.Body, "Metadata": md}, nil); perr != nil {
				t.Fatal(perr)
			}
			call(t, p, pluginabi.MethodRequestComplete, map[string]any{"RequestID": id, "Outcome": "succeeded", "StatusCode": 200, "Metadata": md}, nil)
		}
		return before
	}

	if b := run("m1", "token "+secret); b.Terminate {
		t.Fatalf("masked request terminated: %s", b.ResponseBody)
	}
	if b := run("c1", "hello world"); b.Terminate {
		t.Fatalf("clean request terminated: %s", b.ResponseBody)
	}
	if b := run("b1", "INVALID"); !b.Terminate {
		t.Fatal("invalid JSON must terminate")
	}

	// Reconfigure live to max_findings: 1 and verify HitsTruncated is separate from Partial.
	call(t, p, pluginabi.MethodPluginReconfigure, map[string]any{"config_yaml": []byte("data_dir: " + dir + "\n" + ruleSets(t) + "journal: {store: console, max_findings: 1}\n")}, nil)
	if b := run("t1", "tokens "+secret+" and ada@example.org"); b.Terminate {
		t.Fatalf("truncated-findings request terminated: %s", b.ResponseBody)
	}

	// Reconfigure live to include_finding_values: false and verify originals are omitted.
	call(t, p, pluginabi.MethodPluginReconfigure, map[string]any{"config_yaml": []byte("data_dir: " + dir + "\n" + ruleSets(t) + "journal: {store: console, include_finding_values: false}\n")}, nil)
	if b := run("n1", "token "+secret); b.Terminate {
		t.Fatalf("no-values request terminated: %s", b.ResponseBody)
	}

	if !p.Shutdown() {
		t.Fatal("shutdown did not drain")
	}

	store, err := console.Open(filepath.Join(dir, "journal"), 24*time.Hour, time.Now, console.FileKeys{Dir: filepath.Join(dir, "keys", "journal"), Epoch: "1"})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	page, err := store.Flows(context.Background(), console.FlowQuery{Limit: 10})
	if err != nil || len(page.Items) != 5 {
		t.Fatalf("flows: %+v %v", page, err)
	}
	byReq := map[string]console.Record{}
	for _, item := range page.Items {
		byReq[item.RequestID] = item
	}
	m1 := byReq["m1"]
	if m1.Status != "masked" || m1.MaskStyle != "classic" || m1.Partial || m1.HitsTruncated || !m1.BodiesOmitted {
		t.Fatalf("m1 summary: %+v", m1)
	}
	hidden, err := store.Flow(console.WithoutOriginals(context.Background()), m1.ID)
	if err != nil || len(hidden.Hits) == 0 || hidden.Hits[0].Original != "" || !strings.HasPrefix(hidden.Hits[0].Replacement, "[dlp:") || hidden.OriginalRequest.Available || hidden.SentRequest.Available {
		t.Fatalf("m1 undisclosed: %+v %v", hidden, err)
	}
	revealed, err := store.Flow(console.WithOriginals(context.Background()), m1.ID)
	if err != nil || len(revealed.Hits) == 0 || revealed.Hits[0].Original != secret || !strings.HasPrefix(revealed.Hits[0].Replacement, "[dlp:") || revealed.OriginalRequest.Available || revealed.SentRequest.Available {
		t.Fatalf("m1 disclosed: %+v %v", revealed, err)
	}

	c1 := byReq["c1"]
	if c1.Status != "clean" || c1.Partial || c1.HitsTruncated {
		t.Fatalf("c1 summary: %+v", c1)
	}

	b1 := byReq["b1"]
	if b1.Status != "blocked" || b1.Reason != "unsupported_input" || b1.Partial {
		t.Fatalf("b1 summary: %+v", b1)
	}

	t1 := byReq["t1"]
	if t1.Status != "masked" || t1.Partial || !t1.HitsTruncated {
		t.Fatalf("t1 summary (must not set Partial on hit truncation): %+v", t1)
	}

	n1 := byReq["n1"]
	noVals, err := store.Flow(console.WithOriginals(context.Background()), n1.ID)
	if err != nil || len(noVals.Hits) == 0 || noVals.Hits[0].Original != "" {
		t.Fatalf("n1 with include_finding_values=false kept original: %+v %v", noVals, err)
	}

	for _, suffix := range []string{"", "-wal"} {
		db, e := os.ReadFile(filepath.Join(dir, "journal", "journal.db") + suffix)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			t.Fatal(e)
		}
		if bytes.Contains(db, []byte(secret)) {
			t.Fatal("plugin stored plaintext in metadata mode", suffix)
		}
	}
}
