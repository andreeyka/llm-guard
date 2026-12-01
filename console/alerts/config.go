package alerts

import (
	"errors"
	"math"
	"net/netip"
	"net/url"
	"time"
)

// Config tunes the detector. The host decodes it from its own configuration
// file (the proxy reads the `alerts:` section of config.yaml).
type Config struct {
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

// DefaultConfig returns the defaults applied before the host's overrides.
func DefaultConfig() Config {
	c := Config{Interval: 5 * time.Minute, Cooldown: 6 * time.Hour, FalseShare: 0.2}
	c.Spike.Factor, c.Spike.MinHits = 3, 20
	c.Webhook.Format, c.Webhook.Timeout = "json", 5*time.Second
	return c
}

// Validate reports the first setting the detector cannot run with.
func (c Config) Validate() error {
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
		if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") {
			return errors.New("alerts.webhook.url requires an absolute HTTPS URL (HTTP is allowed only for a literal loopback IP), without credentials or fragment")
		}
		if u.Scheme == "http" {
			ip, err := netip.ParseAddr(u.Hostname())
			if err != nil || ip.Zone() != "" || !ip.IsLoopback() {
				return errors.New("alerts.webhook.url allows HTTP only for a literal loopback IP")
			}
		}
	}
	return nil
}
