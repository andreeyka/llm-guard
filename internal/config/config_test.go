package config

import (
	"strings"
	"testing"
	"time"
)

func TestConfig(t *testing.T) {
	cfg, e := Read(strings.NewReader("{}"))
	if e != nil || cfg.Listen != "127.0.0.1:8080" || cfg.State.TTL != 24*time.Hour || cfg.MaxBodyBytes != 33554432 {
		t.Fatal(cfg, e)
	}
	for _, bad := range []string{"state: {session_ttl: 0s}", "mode: other", "max_body_bytes: 0", "bad: field", "listen: ':8080'"} {
		if _, err := Read(strings.NewReader(bad)); err == nil {
			t.Fatal("accepted", bad)
		}
	}
	if _, e := ProjectKey("mask", ""); e == nil {
		t.Fatal("missing key")
	}
}

func TestUnsupportedPolicy(t *testing.T) {
	for _, p := range []string{"pass", "block", "other"} {
		c, err := Read(strings.NewReader("on_unsupported: " + p))
		if (err == nil) != (p != "other") || err == nil && c.Unsupported != p {
			t.Errorf("policy %s, err %v", p, err)
		}
	}
}
