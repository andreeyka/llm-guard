package config

import (
	"strings"
	"testing"
	"time"
)

func TestAlertsConfig(t *testing.T) {
	c, err := Read(strings.NewReader("alerts: {spike: {factor: 4}}"))
	if err != nil || c.Alerts.Spike.MinHits != 20 || c.Alerts.Spike.Factor != 4 || c.Alerts.Interval != 5*time.Minute || c.Alerts.Webhook.Timeout != 5*time.Second {
		t.Fatal(c.Alerts, err)
	}
	for _, s := range []string{"interval: 0s", "cooldown: -1s", "spike: {factor: .nan}", "spike: {min_hits: 0}", "false_share: 1.1", "webhook: {url: 'file:///tmp/abc'}", "webhook: {format: xml}", "webhook: {timeout: -1s}", "unknown: 3"} {
		if _, err := Read(strings.NewReader("alerts: {" + s + "}")); err == nil {
			t.Error(s)
		}
	}
}
