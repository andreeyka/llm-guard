package inspector

import (
	"encoding/json"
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
