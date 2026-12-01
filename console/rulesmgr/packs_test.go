package rulesmgr

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/rulebundle"
	"github.com/andreeyka/llm-guard/engine/rules"
)

func packFile(t *testing.T, path, version, action string) {
	t.Helper()
	data := fmt.Sprintf("bundle: 1\nname: team\nversion: %q\nfiles:\n  - name: policy.yaml\n    content: |\n      version: 2\n      rules: [{id: email, override: true, action: %s}]\n      exceptions: [{value: 'public@example.test'}]\n", version, action)
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestPackReviewInstallAndOfflineRollback(t *testing.T) {
	for _, mode := range []string{"manual", "auto"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(t.TempDir(), "pack.yaml")
			packFile(t, path, "v1", "observe")
			source := rulebundle.Remote{Location: rulebundle.Source{Source: path, InsecureUnsigned: true}, Interval: rulebundle.Interval(time.Minute)}
			packs := []rulebundle.Pack{{Remote: source, Update: mode}}
			start := func() *Manager {
				m, err := NewWithSources(dir, false, t.TempDir(), false, packs, nil)
				if err != nil {
					t.Fatal(err)
				}
				return m
			}
			m := start()
			if m.Snapshot().Sources["email"].Pack != "team@v1" || len(m.Exceptions()) != 1 {
				t.Fatal(m.Snapshot().Sources["email"])
			}
			now := time.Now().Add(2 * time.Hour)
			m.now = func() time.Time { return now }
			var changes []Change
			m.OnChange(func(c Change) { changes = append(changes, c) })
			packFile(t, path, "v2", "disabled")
			m.refreshSource(context.Background(), m.sources[0])
			st := m.Status().Packs[0]
			if st.Error != nil || st.LastFetch == nil || !st.LastFetch.Equal(now) {
				t.Fatal(st)
			}
			audit := Audit{Actor: "Anna", Reason: "reviewed", Remote: "127.0.0.1"}
			if mode == "manual" {
				if st.Available != "v2" || st.Version != "v1" || len(changes) != 0 {
					t.Fatal(st)
				}
				before, after, token, err := m.PreviewPack(path, false)
				if err != nil || before != m.Snapshot() || before.Revision == after.Revision {
					t.Fatal(err)
				}
				if err = m.ChangePack(path, false, "wrong", audit); err == nil {
					t.Fatal("stale review accepted")
				}
				if err = m.ChangePack(path, false, token, audit); err != nil {
					t.Fatal(err)
				}
				if changes[0].Audit != audit {
					t.Fatal(changes[0].Audit)
				}
			}
			if len(changes) != 1 || changes[0].Trigger != TriggerPack || m.Status().Packs[0].Version != "v2" {
				t.Fatal(m.Status().Packs)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			m = start()
			_, _, token, err := m.PreviewPack(path, true)
			if err != nil {
				t.Fatal(err)
			}
			if err = m.ChangePack(path, true, token, audit); err != nil {
				t.Fatal(err)
			}
			m = start()
			if m.Status().Packs[0].Version != "v1" {
				t.Fatal(m.Status().Packs)
			}
			packFile(t, path, "v2", "disabled")
			m.refreshSource(context.Background(), m.sources[0])
			if m.Status().Packs[0].Version != "v1" {
				t.Fatal("poll undid rollback")
			}
		})
	}
}

func TestRemoteRetainsLastGoodCatalog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(t.TempDir(), "remote.yaml")
	writeRules(t, dir, "ignored.yaml", []byte("broken: true"))
	packFile(t, path, "one", "observe")
	remote := &rulebundle.Remote{Location: rulebundle.Source{Source: path, InsecureUnsigned: true}, Interval: rulebundle.Interval(time.Minute)}
	m, err := NewWithSources(dir, false, t.TempDir(), false, nil, remote)
	if err != nil {
		t.Fatal(err)
	}
	var change Change
	var alert *Problem
	m.OnChange(func(c Change) { change = c })
	m.OnReloadProblem(func(p *Problem) { alert = p })
	if _, err = m.PromotionPatch("team.yaml", nil); !errors.Is(err, ErrRemotePromotion) {
		t.Fatal(err)
	}
	if err = m.SetActionsFor([]rules.RuleID{"email"}, rules.Enforce, 0, Audit{}); err != nil {
		t.Fatal(err)
	}
	packFile(t, path, "two", "disabled")
	m.refreshSource(context.Background(), m.sources[0])
	before := m.Snapshot()
	email, _ := before.Rule("email")
	if change.Trigger != TriggerRemote || email.Action != rules.Enforce || len(m.Status().Changed) != 0 {
		t.Fatal(change.Trigger, email.Action, m.Status().Changed)
	}
	packFile(t, path, "bad", "invalid")
	m.refreshSource(context.Background(), m.sources[0])
	st := m.Status()
	if st.Remote.Version != "two" || st.Remote.Error == nil || st.Remote.Error.Rule != "email" || st.Error == nil || m.Snapshot() != before || alert == nil {
		t.Fatalf("remote %+v, alert %+v", st.Remote, alert)
	}
	if err = m.Reload(); err != nil || alert == nil || m.Status().Error == nil {
		t.Fatal(err, alert)
	}
	packFile(t, path, "three", "observe")
	m.refreshSource(context.Background(), m.sources[0])
	if m.Status().Error != nil || alert != nil || m.Status().Remote.Version != "three" {
		t.Fatal(m.Status().Remote, alert)
	}
}

func TestPackPollingAfterModeChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(t.TempDir(), "pack.yaml")
	packFile(t, path, "first", "observe")
	cfg := rulebundle.Pack{Remote: rulebundle.Remote{Location: rulebundle.Source{Source: path, InsecureUnsigned: true}, Interval: rulebundle.Interval(time.Minute)}, Update: "manual"}
	start := func() *Manager {
		m, err := NewWithSources(dir, false, t.TempDir(), false, []rulebundle.Pack{cfg}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := start()
	packFile(t, path, "next", "disabled")
	m.refreshSource(context.Background(), m.sources[0])
	cfg.Update = "auto"
	m = start()
	m.refreshSource(context.Background(), m.sources[0])
	if st := m.Status().Packs[0]; st.Version != "next" {
		t.Fatalf("pending manual update still held in auto mode: %+v", st)
	}
}

func TestLocalPackSourceInsideRulesDir(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "team.yaml")
	packFile(t, path, "v1", "observe")
	writeRules(t, dir, "project.yaml", []byte("version: 2\nrules: [{id: email, override: true, action: disabled}]"))
	cfg := rulebundle.Pack{Remote: rulebundle.Remote{Location: rulebundle.Source{Source: path, InsecureUnsigned: true}, Interval: rulebundle.Interval(time.Minute)}, Update: "manual"}
	m, err := NewWithSources(dir, false, t.TempDir(), false, []rulebundle.Pack{cfg}, nil)
	if err != nil {
		t.Fatal(err)
	}
	email, _ := m.Snapshot().Rule("email")
	if email.Action != rules.Disabled || m.Snapshot().Sources["email"].Pack != "team@v1" {
		t.Fatal(email.Action, m.Snapshot().Sources["email"])
	}
	packFile(t, path, "v2", "enforce")
	if changed := m.Status().Changed; len(changed) != 0 {
		t.Fatal(changed)
	}
}

func TestRemoteLastFetchSurvivesOfflineRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(t.TempDir(), "team.yaml")
	packFile(t, path, "v1", "observe")
	cfg := &rulebundle.Remote{Location: rulebundle.Source{Source: path, InsecureUnsigned: true}, Interval: rulebundle.Interval(time.Minute)}
	m, err := NewWithSources(dir, false, t.TempDir(), false, nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(4 * time.Hour).UTC()
	m.now = func() time.Time { return now }
	before := m.Snapshot()
	m.refreshSource(context.Background(), m.sources[0])
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if m.Snapshot() != before {
		t.Fatal("unchanged source republished")
	}
	m, err = NewWithSources(dir, false, t.TempDir(), false, nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if stamp := m.Status().Remote.LastFetch; stamp == nil || !stamp.Equal(now) {
		t.Fatal(stamp)
	}
}

func TestPackFailureKeepsDiskErrorVisible(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(t.TempDir(), "team.yaml")
	packFile(t, path, "one", "observe")
	p := rulebundle.Pack{Remote: rulebundle.Remote{Location: rulebundle.Source{Source: path, InsecureUnsigned: true}, Interval: rulebundle.Interval(time.Minute)}, Update: "auto"}
	m, err := NewWithSources(dir, false, t.TempDir(), false, []rulebundle.Pack{p}, nil)
	if err != nil {
		t.Fatal(err)
	}
	writeRules(t, dir, "broken.yaml", []byte("invalid: true"))
	if err = m.Reload(); err == nil {
		t.Fatal("invalid project accepted")
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	m.refreshSource(context.Background(), m.sources[0])
	s := m.Status()
	if s.Error == nil || s.Error.File != "broken.yaml" || s.Packs[0].Error == nil {
		t.Fatal(s.Error, s.Packs)
	}
	packFile(t, path, "two", "disabled")
	m.refreshSource(context.Background(), m.sources[0])
	s = m.Status()
	if s.Error == nil || s.Error.File != "broken.yaml" || s.Packs[0].Version != "two" || s.Packs[0].Error != nil {
		t.Fatal(s.Error, s.Packs)
	}
}

func TestBundleBootstrapIsOneCatalogInConfigOrder(t *testing.T) {
	dir, upstream := t.TempDir(), t.TempDir()
	mk := func(name, action string) rulebundle.Remote {
		path := filepath.Join(upstream, name+".yaml")
		b := rulebundle.Bundle{Format: 1, Name: name, Version: "release/1", Files: []rulebundle.File{
			{Name: "policy.yaml", Content: fmt.Sprintf("version: 2\nrules: [{id: email, override: true, action: %s}]\n", action)},
		}}
		data, err := b.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return rulebundle.Remote{Location: rulebundle.Source{Source: path, InsecureUnsigned: true}, Interval: rulebundle.Interval(time.Minute)}
	}
	packs := []rulebundle.Pack{{Remote: mk("first", "disabled"), Update: "manual"}, {Remote: mk("second", "observe"), Update: "manual"}}
	remote := mk("common", "bad")
	if _, err := NewWithSources(dir, false, t.TempDir(), false, packs, &remote); err == nil {
		t.Fatal("invalid final bundle installed")
	}
	if _, err := os.Stat(filepath.Join(dir, ".packs")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial bootstrap: %v", err)
	}
	remote = mk("common", "enforce")
	m, err := NewWithSources(dir, false, t.TempDir(), false, packs, &remote)
	if err != nil {
		t.Fatal(err)
	}
	rule, _ := m.Snapshot().Rule("email")
	src := m.Snapshot().Sources["email"]
	if rule.Action != rules.Enforce || src.Pack != "second@release/1" || !slices.Equal(src.Layers, []string{"first@release/1/policy.yaml", "second@release/1/policy.yaml", "common@release/1/policy.yaml"}) {
		t.Fatal(src, rule.Action)
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestRunSourcesRecoversPanic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(t.TempDir(), "pack.yaml")
	packFile(t, path, "v1", "observe")
	cfg := rulebundle.Pack{
		Remote: rulebundle.Remote{
			Location: rulebundle.Source{Source: path, InsecureUnsigned: true},
			Interval: rulebundle.Interval(10 * time.Millisecond),
		},
		Update: "auto",
	}
	m, err := NewWithSources(dir, false, t.TempDir(), false, []rulebundle.Pack{cfg}, nil)
	if err != nil {
		t.Fatal(err)
	}

	var logBuf syncBuffer
	prevLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, nil)))
	defer slog.SetDefault(prevLogger)

	const panicSecret = "CANARY_PANIC_SECRET_XYZ"
	var calls atomic.Int32
	panicked := make(chan struct{})
	recovered := make(chan struct{})
	m.OnChange(func(Change) {
		switch calls.Add(1) {
		case 1:
			close(panicked)
			panic(panicSecret)
		case 2:
			close(recovered)
		}
	})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.RunSources(ctx)
	}()

	packFile(t, path, "v2", "disabled")
	select {
	case <-panicked:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for panicking refresh")
	}

	// Polling should continue after the panic is recovered and the manager lock is released.
	packFile(t, path, "v3", "enforce")
	select {
	case <-recovered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for subsequent refresh after recovered panic")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("RunSources did not exit after context cancellation")
	}

	logs := logBuf.String()
	if !strings.Contains(logs, "rule source refresh panicked") {
		t.Fatalf("expected panic recovery log, got: %s", logs)
	}
	if strings.Contains(logs, panicSecret) {
		t.Fatalf("panic payload leaked into log output: %s", logs)
	}
}
