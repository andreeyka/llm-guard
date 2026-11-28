package config

import (
	"errors"
	"math"
	"net/url"
	"time"
)

type AlertsConfig struct {
	Interval time.Duration `yaml:"interval"`
	Cooldown time.Duration `yaml:"cooldown"`
	Spike    struct {
		Factor  float64 `yaml:"factor"`
		MinHits int     `yaml:"min_hits"`
	} `yaml:"spike"`
	FalseShare float64 `yaml:"false_share"`
	Webhook    struct {
		URL     string        `yaml:"url"`
		Format  string        `yaml:"format"`
		Timeout time.Duration `yaml:"timeout"`
	} `yaml:"webhook"`
}

func DefaultAlerts() AlertsConfig {
	c := AlertsConfig{Interval: 5 * time.Minute, Cooldown: 6 * time.Hour, FalseShare: 0.2}
	c.Spike.Factor, c.Spike.MinHits = 3, 20
	c.Webhook.Format, c.Webhook.Timeout = "json", 5*time.Second
	return c
}
func (c AlertsConfig) validate() error {
	if c.Interval <= 0 || c.Cooldown <= 0 {
		return errors.New("alerts.interval and alerts.cooldown must be positive")
	}
	if !(c.Spike.Factor > 1) || math.IsInf(c.Spike.Factor, 0) || c.Spike.MinHits < 1 {
		return errors.New("alerts.spike requires finite factor > 1 and positive min_hits")
	}
	if !(c.FalseShare >= 0 && c.FalseShare <= 1) {
		return errors.New("alerts.false_share must be between 0 and 1")
	}
	if c.Webhook.Timeout <= 0 || c.Webhook.Format != "json" && c.Webhook.Format != "slack" {
		return errors.New("alerts.webhook requires positive timeout and format json or slack")
	}
	if c.Webhook.URL != "" {
		u, err := url.Parse(c.Webhook.URL)
		if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return errors.New("alerts.webhook.url requires an absolute HTTP(S) URL")
		}
	}
	return nil
}
