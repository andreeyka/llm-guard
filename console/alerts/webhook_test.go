package alerts

import (
	"context"
	"encoding/json"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWebhookConfigSchemes(t *testing.T) {
	for _, tc := range []struct {
		url   string
		valid bool
	}{
		{"http://example.com/x", false}, {"http://localhost/x", false},
		{"http://10.0.0.1/x", false}, {"http://127.0.0.1:1/x", true},
		{"http://[::1]/x", true}, {"https://h/x", true},
		{"https://u:p@h/x", false}, {"https://h/x#f", false},
	} {
		t.Run(tc.url, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Webhook.URL = tc.url
			if err := cfg.Validate(); (err == nil) != tc.valid {
				t.Fatalf("Validate() = %v, valid=%v", err, tc.valid)
			}
		})
	}
}

func TestWebhookRecordsRecovery(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(500)
		}
		io.WriteString(w, "response")
	}))
	defer server.Close()
	cfg := DefaultConfig()
	cfg.Webhook.URL = server.URL
	d := New(cfg, time.Now)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); d.sendLoop(ctx) }()
	defer func() { cancel(); <-done }()
	d.queue <- Alert{}
	deadline := time.Now().Add(2 * time.Second)
	for d.Snapshot().Webhook.Failures != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	d.queue <- Alert{}
	for time.Now().Before(deadline) {
		b, _ := json.Marshal(d.Snapshot().Webhook)
		var status struct {
			LastErrorAt   time.Time `json:"last_error_at"`
			LastSuccessAt time.Time `json:"last_success_at"`
		}
		json.Unmarshal(b, &status)
		if status.LastSuccessAt.After(status.LastErrorAt) && !status.LastErrorAt.IsZero() {
			s := d.Snapshot().Webhook
			if s.Failures != 1 || s.LastError == "" {
				t.Fatal(s)
			}
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("webhook did not record failure and recovery timestamps")
}

type responseTransport struct{ body *trackedBody }

func (r responseTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: r.body, Header: make(http.Header)}, nil
}

type trackedBody struct {
	io.Reader
	read   int
	closed bool
}

func (b *trackedBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	b.read += n
	return n, err
}
func (b *trackedBody) Close() error { b.closed = true; return nil }
func TestWebhookDrainsBoundedResponse(t *testing.T) {
	for _, size := range []int{100, 8192} {
		body := &trackedBody{Reader: strings.NewReader(strings.Repeat("x", size))}
		cfg := DefaultConfig()
		cfg.Webhook.URL = "https://example.test"
		d := New(cfg, time.Now)
		if err := d.post(t.Context(), &http.Client{Transport: responseTransport{body}}, Alert{}); err != "" {
			t.Fatal(err)
		}
		if body.read != min(size, 4096) || !body.closed {
			t.Fatalf("read=%d closed=%v", body.read, body.closed)
		}
	}
}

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
			cfg := DefaultConfig()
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
