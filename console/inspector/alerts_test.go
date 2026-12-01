package inspector

import (
	"encoding/json"
	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/alerts"
	"net/http/httptest"
	"testing"
)

func TestReadAlerts(t *testing.T) {
	handler := legacyHandler(nil, nil, WithAlerts(func() alerts.Status {
		return alerts.Status{Active: 1, Alerts: []alerts.Entry{{Alert: alerts.Alert{Kind: "drop", Rule: "email"}}}}
	}))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/alerts", nil))
	var s alerts.Status
	if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil || w.Code != 200 || s.Active != 1 || len(s.Alerts) != 1 || s.Alerts[0].Rule != "email" {
		t.Fatal(w.Code, w.Body.String(), err)
	}
}

func TestAlertsWebhookRecoveryMapping(t *testing.T) {
	var status alerts.Status
	if err := json.Unmarshal([]byte(`{"webhook":{"last_error":"previous failure","last_error_at":"2026-01-01T00:00:00Z","last_success_at":"2026-01-01T00:00:01Z"}}`), &status); err != nil {
		t.Fatal(err)
	}
	svc := NewServices(instance, "proxy", nil, nil, WithAlerts(func() alerts.Status { return status }))
	result, err := svc.Alerts(as(t, console.ScopeRead), console.Request{Meta: meta})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Webhook map[string]any `json:"webhook"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	if out.Webhook["last_error_at"] != "2026-01-01T00:00:00Z" || out.Webhook["last_success_at"] != "2026-01-01T00:00:01Z" {
		t.Fatal(string(body))
	}
}
