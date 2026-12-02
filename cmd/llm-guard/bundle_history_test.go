package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/rulebundle"
	"github.com/andreeyka/llm-guard/console/rulehistory"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
)

func TestSignedRemoteHistoryAndOfflineVerification(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(t.TempDir(), "remote.yaml")
	write := func(version, action string) []byte {
		t.Helper()
		data := []byte(fmt.Sprintf("bundle: 1\nname: team\nversion: %q\nfiles:\n  - name: policy.yaml\n    content: |\n      version: 2\n      rules: [{id: email, override: true, action: %s}]\n", version, action))
		sig := []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data)))
		if err := os.WriteFile(source, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(source+".sig", sig, 0600); err != nil {
			t.Fatal(err)
		}
		return sig
	}
	write("v1", "observe")
	remote := &rulebundle.Remote{
		Location: rulebundle.Source{Source: source, PublicKey: "ed25519:" + base64.StdEncoding.EncodeToString(pub)},
		Interval: rulebundle.Interval(100 * time.Millisecond),
	}
	historyDir := t.TempDir()
	if err := os.Chmod(historyDir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := rulehistory.Open(filepath.Join(historyDir, "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	dir, endpoints := t.TempDir(), t.TempDir()
	start := func(listeners ...func(rulesmgr.Change)) (*rulesmgr.Manager, error) {
		return rulesmgr.NewWithSources(dir, false, endpoints, false, nil, remote, listeners...)
	}
	m, err := start(recordRuleChange(store))
	if err != nil {
		t.Fatal(err)
	}
	changed := make(chan struct{}, 1)
	m.OnChange(func(c rulesmgr.Change) {
		if c.Trigger == rulesmgr.TriggerRemote {
			select {
			case changed <- struct{}{}:
			default:
			}
		}
	})
	sig := write("v2", "disabled")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	done := make(chan struct{})
	go func() { defer close(done); m.RunSources(ctx) }()
	select {
	case <-changed:
	case <-ctx.Done():
		t.Errorf("remote did not publish: %+v", m.Status().Remote)
	}
	cancel()
	<-done
	page, err := store.List(t.Context(), "email", 10, 0)
	if err != nil || len(page.Items) == 0 {
		t.Fatal(page, err)
	}
	event := page.Items[0]
	if event.Trigger != "remote" || !strings.Contains(event.Before, "action: observe") || !strings.Contains(event.After, "action: disabled") {
		t.Fatalf("%+v", event)
	}

	if err := os.Remove(source); err != nil {
		t.Fatal(err)
	}
	if _, err = start(); err != nil {
		t.Fatal("offline startup", err)
	}
	var installed string
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !strings.HasSuffix(path, ".sig") {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Equal(bytes.TrimSpace(data), sig) {
			installed = path
		}
		return nil
	})
	if err != nil || installed == "" {
		t.Fatal("missing installed signature", err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	remote.Location.PublicKey = "ed25519:" + base64.StdEncoding.EncodeToString(otherPub)
	if _, err = start(); err == nil {
		t.Fatal("accepted installed bundle with a different trusted key")
	}
	remote.Location.PublicKey = "ed25519:" + base64.StdEncoding.EncodeToString(pub)
	sig[0] = '!'
	if err := os.WriteFile(installed, sig, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = start(); err == nil {
		t.Fatal("accepted corrupted installed signature")
	}
}

func TestVersionOnlyPackChangesCarryAudit(t *testing.T) {
	source := filepath.Join(t.TempDir(), "pack.yaml")
	publish := func(version string) {
		t.Helper()
		if err := os.WriteFile(source, []byte(fmt.Sprintf("bundle: 1\nname: policy\nversion: %q\nfiles: []\n", version)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	publish("v1")
	historyDir := t.TempDir()
	if err := os.Chmod(historyDir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := rulehistory.Open(filepath.Join(historyDir, "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	pack := rulebundle.Pack{Remote: rulebundle.Remote{Location: rulebundle.Source{Source: source, InsecureUnsigned: true}, Interval: rulebundle.Interval(100 * time.Millisecond)}, Update: "manual"}
	m, err := rulesmgr.NewWithSources(t.TempDir(), false, t.TempDir(), false, []rulebundle.Pack{pack}, nil, recordRuleChange(store))
	if err != nil {
		t.Fatal(err)
	}
	publish("v2")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	done := make(chan struct{})
	go func() { defer close(done); m.RunSources(ctx) }()
	defer func() { cancel(); <-done }()
	for m.Status().Packs[0].Available != "v2" {
		select {
		case <-ctx.Done():
			t.Fatal("pending version not detected")
		case <-time.After(10 * time.Millisecond):
		}
	}
	audit := rulesmgr.Audit{Actor: "Anna", Reason: "reviewed", Remote: "127.0.0.1"}
	for _, rollback := range []bool{false, true} {
		a, b, token, err := m.PreviewPack(source, rollback)
		if err != nil || a.Revision != b.Revision {
			t.Fatal(err)
		}
		if err = m.ChangePack(source, rollback, token, audit); err != nil {
			t.Fatal(err)
		}
	}
	page, err := store.List(t.Context(), "", 10, 0)
	if err != nil || len(page.Items) != 2 {
		t.Fatalf("history after apply and rollback: %+v, %v", page, err)
	}
	for i, e := range page.Items {
		if e.Target != "bundle" || e.Actor != audit.Actor || e.Reason != audit.Reason || e.Remote != audit.Remote || e.Trigger != "pack" {
			t.Fatal(e)
		}
		want := "policy@v1"
		if i == 1 {
			want = "policy@v2"
		}
		if !strings.Contains(e.After, want) {
			t.Fatal(e)
		}
	}
}
