package alerts

import (
	"context"
	"encoding/json"
	"llm-guard/internal/config"
	"llm-guard/internal/rulesmgr"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWebhook(t *testing.T) {
	for _, format := range []string{"slack", "json"} {
		t.Run(format, func(t *testing.T) {
			payloads := make(chan map[string]any, 2)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" {
					t.Error("unexpected request", r.Method, r.Header)
				}
				var payload map[string]any
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
					t.Error(err)
				}
				payloads <- payload
				http.Error(w, "sensitive response", 503)
			}))
			defer server.Close()
			cfg := config.DefaultAlerts()
			cfg.Webhook.URL = server.URL + "/secret-token"
			cfg.Webhook.Format = format
			d := New(cfg, time.Now)
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() { defer close(done); d.Run(ctx, nil) }()
			defer func() { cancel(); <-done }()
			d.Reload(&rulesmgr.Problem{File: "project.yaml", Rule: "email", Field: "action", Detail: "secret value"})
			d.Reload(nil)
			for i := 0; i < 2; i++ {
				select {
				case p := <-payloads:
					var msg string
					if format == "slack" {
						msg, _ = p["text"].(string)
						if len(p) != 1 {
							t.Fatal(p)
						}
					} else {
						msg, _ = p["message"].(string)
						if p["kind"] != "reload" || p["rule"] != "email" || p["at"] == nil || p["severity"] != []string{"warning", "info"}[i] {
							t.Fatal(p)
						}
					}
					if strings.Contains(msg, "secret") || (i == 0 && !strings.Contains(msg, "project.yaml · email · action")) || (i == 1 && !strings.Contains(msg, "снова")) {
						t.Fatal(msg)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("missing webhook")
				}
			}
			deadline := time.Now().Add(3 * time.Second)
			for d.Snapshot().Webhook.Failures != 2 && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if s := d.Snapshot().Webhook; s.Failures != 2 || s.LastError != "Вебхук вернул HTTP 503" {
				t.Fatal(s)
			}
		})
	}
}
