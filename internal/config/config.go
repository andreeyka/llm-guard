package config

import (
	"encoding/base64"
	"errors"
	"gopkg.in/yaml.v3"
	"io"
	"llm-guard/internal/domain"
	"math"
	"net"
	"path"
	"strings"
	"time"
)

type CacheConfig struct {
	MaxBytes   int           `yaml:"max_bytes"`
	MaxEntries int           `yaml:"max_entries"`
	TTL        time.Duration `yaml:"ttl"`
}

type Config struct {
	Work          domain.WorkLimits `yaml:"work"`
	Cache         *CacheConfig      `yaml:"cache"`
	Journal       JournalConfig     `yaml:"journal"`
	Admin         AdminConfig       `yaml:"admin"`
	Listen        string            `yaml:"listen"`
	Mode          string            `yaml:"mode"`
	MaxBodyBytes  int64             `yaml:"max_body_bytes"`
	Unsupported   string            `yaml:"on_unsupported"`
	CADir         string            `yaml:"ca_dir"`
	TrustedClient string            `yaml:"trusted_client"`
	State         struct {
		TTL time.Duration `yaml:"session_ttl"`
	} `yaml:"state"`
	Endpoints struct {
		ExtraDir *string `yaml:"extra_dir"`
	} `yaml:"endpoints"`
	Rules struct {
		ExtraDir *string `yaml:"extra_dir"`
	} `yaml:"rules"`
	Intercept struct {
		Bypass []string `yaml:"bypass"`
		Sniff  bool     `yaml:"sniff_body"`
	} `yaml:"intercept"`
}

func Read(r io.Reader) (Config, error) {
	c := Config{Work: domain.DefaultWorkLimits(), Listen: "127.0.0.1:8080", Mode: "mask", MaxBodyBytes: 32 << 20, Unsupported: "pass", CADir: ".llm-guard-ca"}
	c.Journal = JournalConfig{Enabled: true, StoreBodies: true, Dir: ".llm-guard-journal", TTL: Retention(30 * 24 * time.Hour), StoreOriginals: true}
	c.Admin.Listen = "127.0.0.1:9081"
	c.State.TTL = 24 * time.Hour
	c.Intercept.Sniff = true
	d := yaml.NewDecoder(r)
	d.KnownFields(true)
	if err := d.Decode(&c); err != nil {
		return c, err
	}
	var extra any
	if !errors.Is(d.Decode(&extra), io.EOF) {
		return c, errors.New("expected one config document")
	}
	if err := c.Work.Validate(); err != nil {
		return c, errors.New("invalid work limits or accounting mode")
	}
	if v := c.Cache; v != nil && (v.MaxBytes <= 0 || v.MaxEntries <= 0 || v.TTL <= 0) {
		return c, errors.New("cache requires positive max_bytes, max_entries and ttl")
	}
	if c.Journal.Dir == "" || c.Journal.TTL <= 0 || !localAddress(c.Admin.Listen) {
		return c, errors.New("invalid journal configuration or admin loopback address")
	}
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return c, errors.New("listen must use an explicit loopback address")
	}
	if c.Mode != "mask" && c.Mode != "redact" && c.Mode != "observe" || c.MaxBodyBytes <= 0 || c.MaxBodyBytes >= math.MaxInt32 || c.State.TTL <= 0 || (c.Unsupported != "pass" && c.Unsupported != "block") || c.CADir == "" {
		return c, errors.New("invalid mode, size, ttl, ca_dir or unsupported policy")
	}
	for _, p := range c.Intercept.Bypass {
		if _, err := path.Match(p, ""); err != nil {
			return c, err
		}
	}
	return c, nil
}
func (c Config) Bypassed(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, pattern := range c.Intercept.Bypass {
		if ok, _ := path.Match(strings.ToLower(pattern), host); ok {
			return true
		}
	}
	return false
}
func ProjectKey(mode, encoded string) (domain.SessionKey, error) {
	if encoded == "" && mode != "mask" {
		return domain.SessionKey{}, nil
	}
	b, e := base64.StdEncoding.Strict().DecodeString(encoded)
	if e != nil || len(b) != 32 {
		return domain.SessionKey{}, errors.New("LLM_GUARD_PROJECT_KEY requires 32 base64-encoded bytes")
	}
	return domain.NewSessionKey([32]byte(b)), nil
}
