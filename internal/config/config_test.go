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

func TestJournalConfiguration(t *testing.T) {
	cfg, e := Read(strings.NewReader("{}"))
	if e != nil || !cfg.Journal.Enabled || !cfg.Journal.StoreBodies || !cfg.Journal.StoreOriginals || cfg.Admin.Listen != "127.0.0.1:9081" || time.Duration(cfg.Journal.TTL) != 30*24*time.Hour {
		t.Fatal(cfg, e)
	}
	cfg, e = Read(strings.NewReader("journal: {ttl: 7d, store_originals: false}"))
	if e != nil || cfg.Journal.StoreOriginals || time.Duration(cfg.Journal.TTL) != 7*24*time.Hour {
		t.Fatal(cfg, e)
	}
	cfg, e = Read(strings.NewReader("journal: {enabled: false, store_bodies: false}"))
	if e != nil || cfg.Journal.Enabled || cfg.Journal.StoreBodies || !cfg.Journal.StoreOriginals {
		t.Fatal(cfg, e)
	}
	for _, s := range []string{"journal: {ttl: 0d}", "journal: {ttl: 999999999d}", "admin: {listen: '0.0.0.0:9081'}"} {
		if _, e = Read(strings.NewReader(s)); e == nil {
			t.Fatal("accepted", s)
		}
	}
}

func TestWorkConfigDefaultsAndOverrides(t *testing.T) {
	c, err := Read(strings.NewReader("work: {max_candidates: 12000}"))
	if err != nil || c.Work.ScanBytes != 32<<20 || c.Work.Tokens != 4096 || c.Work.Candidates != 12000 {
		t.Fatal(c.Work, err)
	}
	for _, bad := range []string{"work: {max_scan_bytes: 0}", "work: {max_input_tokens: -1}", "work: {max_candidates: 999999999999999999999}", "work: {extra: 1}", "work: {accounting: measured}", "cache: {max_bytes: 1}"} {
		if _, err := Read(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
