package guard

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/gorilla/websocket"
)

// mcpToken is a provider credential the rules recognize as a secret.
const mcpToken = canaryKey

// fullRecords loads every journaled exchange with its bodies and hits.
func fullRecords(t *testing.T, store *journal.Store) []journal.Record {
	t.Helper()
	page, err := store.Flows(context.Background(), journal.FlowQuery{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	var out []journal.Record
	for _, item := range page.Items {
		r, err := store.Flow(journal.WithOriginals(context.Background()), item.ID)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

// noCredentialInJournal fails when any record, bodies, hits and snippets
// included, holds the token; it returns the records.
func noCredentialInJournal(t *testing.T, store *journal.Store) []journal.Record {
	t.Helper()
	recs := fullRecords(t, store)
	for _, r := range recs {
		raw, _ := json.Marshal(r)
		if strings.Contains(string(raw), mcpToken) {
			t.Fatalf("journal keeps the provider credential: %s", raw)
		}
	}
	return recs
}

// A provider credential (the token of an MCP server the provider calls)
// reaches the provider exactly as sent, while the journal, which keeps
// originals here, holds only its mark; under provider_credentials: block the
// request is refused, even when on_unsupported would pass it.
func TestProviderCredentialsReachProviderNotJournal(t *testing.T) {
	claude := `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"mail ` + canaryEmail + `"}],` +
		`"mcp_servers":[{"type":"url","url":"https://mcp.test/sse","name":"crm","authorization_token":"` + mcpToken + `"}]}`
	responses := `{"model":"m","input":"mail ` + canaryEmail + `","tools":[{"type":"mcp","server_label":"crm","server_url":"https://mcp.test",` +
		`"authorization":"` + mcpToken + `","headers":{"X-Api-Key":"` + mcpToken + `"}}]}`
	for _, policy := range []string{"allow", "block", "block_pass"} {
		t.Run(policy, func(t *testing.T) {
			store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			w := journal.NewWriter(store, true, true)
			source := "bootstrap: {provider_credentials: " + strings.TrimSuffix(policy, "_pass") + "}"
			if policy == "block_pass" {
				source = "bootstrap: {provider_credentials: block, on_unsupported: pass}"
			}
			provider := newRecordingProvider(t)
			a := guardWithEndpoint(t, source, provider, w)
			addr, shutdown := startGuardProxyShutdown(t, a, a.cfg.MaxBodyBytes)
			defer shutdown()
			var statuses []int
			for _, req := range []struct{ path, body string }{{"/v1/messages", claude}, {"/v1/responses", responses}} {
				status, reply := postThroughProxy(t, addr, provider.URL+req.path, []byte(req.body))
				statuses = append(statuses, status)
				if policy != "allow" && (status != http.StatusUnprocessableEntity || !strings.Contains(string(reply), engine.CodeProviderCredential)) {
					t.Fatalf("%s: %d %s", req.path, status, reply)
				}
			}
			shutdown()
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			n, bodies := provider.received()
			if policy != "allow" {
				if n != 0 {
					t.Fatalf("provider read %d refused requests", n)
				}
			} else {
				if n != 2 {
					sizes := make([]int, len(bodies))
					for i, body := range bodies {
						sizes[i] = len(body)
					}
					t.Fatalf("provider read %d requests (%v); body sizes %v; journal records %d", n, statuses, sizes, len(fullRecords(t, store)))
				}
				// Claude carries the token once, the Responses MCP tool twice.
				for i, want := range []int{1, 2} {
					if strings.Contains(string(bodies[i]), canaryEmail) || strings.Count(string(bodies[i]), mcpToken) != want {
						t.Fatalf("provider read %s", bodies[i])
					}
				}
			}
			recs := noCredentialInJournal(t, store)
			if len(recs) != 2 {
				t.Fatalf("journal has %d records", len(recs))
			}
			for _, r := range recs {
				if !r.OriginalRequest.Available || !strings.Contains(r.OriginalRequest.Text, `"[provider_credential]"`) {
					t.Fatalf("original request without the mark: %+v", r.OriginalRequest)
				}
				if policy != "allow" && (r.Status != statusBlocked || r.Reason != engine.CodeProviderCredential) {
					t.Fatalf("refusal journaled as %s %s", r.Status, r.Reason)
				}
			}
		})
	}
}

// Over WebSocket a response.create with a remote MCP tool keeps its token
// for the provider and out of the journal.
func TestWebSocketProviderCredentials(t *testing.T) {
	provider := newResponsesSocket(t, false)
	store, s := openJournal(t)
	addr, roots := socketGuardWith(t, "{}", provider.Server, "", s)
	c, _ := dialSocket(t, addr, roots, socketURL(provider.Server))
	msg := create("mail "+canaryEmail, `,"tools":[{"type":"mcp","server_label":"crm","server_url":"https://mcp.test","authorization":"`+mcpToken+`"}]`)
	if err := c.WriteMessage(websocket.TextMessage, msg); err != nil {
		t.Fatal(err)
	}
	readAnswer(t, c)
	if got := provider.messages(); len(got) != 1 || !strings.Contains(got[0], mcpToken) || strings.Contains(got[0], canaryEmail) {
		t.Fatalf("provider read %q", got)
	}
	var recs []journal.Record
	for deadline := time.Now().Add(5 * time.Second); len(recs) == 0 && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		recs = records(t, store)
	}
	if len(recs) != 1 {
		t.Fatalf("journal: %d records", len(recs))
	}
	noCredentialInJournal(t, store)
}
