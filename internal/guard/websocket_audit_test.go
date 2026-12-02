package guard

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/gorilla/websocket"
	"llm-guard/internal/config"
)

func TestWebSocketPassedUpgradeDelivery(t *testing.T) {
	for _, path := range []string{"/v1/chat/completions", "/unknown", "/v1/files"} {
		for _, pass := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/pass=%v", path, pass), func(t *testing.T) {
				a, rec := recordedAddon(t, func(c *config.Config) {
					if pass {
						c.Bootstrap.OnUnsupported = "pass"
						c.Bootstrap.FileOperations = "allow"
					}
				})
				f := flowFor(path, "")
				f.Request.URL.Host = "api.openai.com"
				f.Request.Method = "GET"
				f.Request.Header.Set("Connection", "Upgrade")
				f.Request.Header.Set("Upgrade", "websocket")
				a.Requestheaders(f)
				ev := rec.event(t, f)
				if pass {
					if f.Response != nil || ev.Delivery.Outcome != engine.DeliverySucceeded {
						t.Fatalf("response=%+v delivery=%+v", f.Response, ev.Delivery)
					}
				} else if f.Response == nil || f.Response.StatusCode != http.StatusUnprocessableEntity || ev.Delivery.Outcome != engine.DeliveryRejected || ev.Delivery.StatusCode != 422 {
					t.Fatalf("response=%+v delivery=%+v", f.Response, ev.Delivery)
				}
			})
		}
	}
}

func TestWebSocketEarlyRefusalKeepsOriginal(t *testing.T) {
	for _, reason := range []string{engine.CodeMissingParent, "websocket_overlapping_message"} {
		t.Run(reason, func(t *testing.T) {
			store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			w := journal.NewWriter(store, true, true)
			defer w.Close()
			a := journaled(t, nil, w, true, true)
			f := flowFor("/backend-api/codex/responses", "")
			f.Request.URL.Host = "chatgpt.com"
			f.Request.Method = "GET"
			f.Request.Header.Set("Connection", "Upgrade")
			f.Request.Header.Set("Upgrade", "websocket")
			a.Requestheaders(f)
			s, ok := a.WebSocketRelay(f).(*socket)
			if !ok {
				t.Fatal("no relay")
			}
			s.proto.TurnWait = 0
			typ := "response.create"
			if reason == engine.CodeMissingParent {
				s.lost = true
				typ = "response.append"
			} else {
				s.turn = &turn{done: make(chan struct{})}
			}
			data := []byte(fmt.Sprintf(`{"type":%q,"input":"ada@lab.test","tools":[{"type":"mcp","server_label":"test","server_url":"https://mcp.test","authorization":"secret-mcp-token"}]}`, typ))
			err = s.Client(websocket.TextMessage, data, func(int, []byte) error { t.Error("refused message forwarded"); return nil })
			if err == nil || !strings.Contains(err.Error(), reason) {
				t.Fatalf("error=%v", err)
			}
			if err = w.Close(); err != nil {
				t.Fatal(err)
			}
			r, err := store.Flow(journal.WithOriginals(t.Context()), f.Id.String()+"/1")
			if err != nil || r.Reason != reason || !r.OriginalRequest.Available {
				t.Fatalf("record=%+v err=%v", r, err)
			}
			b, _ := json.Marshal(r)
			if strings.Contains(string(b), "secret-mcp-token") || !strings.Contains(r.OriginalRequest.Text, "ada@lab.test") {
				t.Fatalf("unsafe or missing original: %s", b)
			}
		})
	}
}
