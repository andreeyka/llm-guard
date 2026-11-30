package rulesmgr

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/andreeyka/llm-guard/engine/catalog"
	"github.com/andreeyka/llm-guard/engine/domain"
	"github.com/andreeyka/llm-guard/engine/rules"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

const added = `{id: local-foo, action: enforce, category: PII, pattern: 'FOO[0-9]+', layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}}`

func doc(entries ...string) []byte {
	s := "version: 2\nrules:\n"
	for _, e := range entries {
		s += "  - " + e + "\n"
	}
	return []byte(s)
}
func TestCatalogOverlay(t *testing.T) {
	change := "{id: email, override: true, action: disabled}"
	makeFS := func(x ...string) fstest.MapFS { return fstest.MapFS{"local.yaml": &fstest.MapFile{Data: doc(x...)}} }
	base, e := catalog.LoadLayers(rules.FS, nil)
	if e != nil {
		t.Fatal(e)
	}
	got, e := catalog.LoadLayers(rules.FS, makeFS(added, change))
	if e != nil || len(got.Rules) != len(base.Rules)+1 {
		t.Fatal(e)
	}
	for _, r := range got.Rules {
		if r.ID == "email" && r.Action != "disabled" {
			t.Fatal("still enabled")
		}
	}
	for _, bad := range []string{"{id: absent, override: true, action: disabled}", "{id: email, action: disabled}", "{id: email, override: true, action: disabled, typo: true}"} {
		if _, e := catalog.LoadLayers(rules.FS, makeFS(bad)); e == nil {
			t.Fatal(bad)
		}
	}
	// Overrides stack across files; a new rule defined twice does not.
	d := makeFS(change)
	d["second.yaml"] = &fstest.MapFile{Data: doc("{id: email, override: true, action: enforce}")}
	if got, e := catalog.LoadLayers(rules.FS, d); e != nil || got.Rules[got.Index("email")].Action != "enforce" {
		t.Fatal("stacked override", e)
	}
	d = makeFS(added)
	d["second.yaml"] = &fstest.MapFile{Data: doc(added)}
	if _, e := catalog.LoadLayers(rules.FS, d); e == nil {
		t.Fatal("cross-file duplicate")
	}
}
func TestAtomicReload(t *testing.T) {
	dir := t.TempDir()
	m, e := New(dir, false)
	if e != nil {
		t.Fatal(e)
	}
	before := m.Engine()
	f := filepath.Join(dir, "local.yaml")
	if e = os.WriteFile(f, doc(added), 0600); e != nil {
		t.Fatal(e)
	}
	if e = m.Reload(); e != nil {
		t.Fatal(e)
	}
	after := m.Engine()
	if after == before {
		t.Fatal("not published")
	}
	if e = os.WriteFile(f, []byte("unknown: ["), 0600); e != nil {
		t.Fatal(e)
	}
	if m.Reload() == nil || m.Engine() != after {
		t.Fatal("bad reload replaced engine")
	}
	for _, optional := range []bool{false, true} {
		_, e = New(filepath.Join(dir, "missing"), optional)
		if (e == nil) != optional {
			t.Fatal(fmt.Sprint(optional, e))
		}
	}
}
func TestRoleTypoRejectsReload(t *testing.T) {
	dir := t.TempDir()
	m, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	before := m.Engine()
	d := doc(`{id: policy, action: enforce, category: PII, pattern: 'db:[0-9]+', layout: {value: $match, format: host_port, fields: {host: {type: domain_name}, prto: {type: port}}}}`)
	if err = os.WriteFile(filepath.Join(dir, "ports.yaml"), d, 0600); err != nil {
		t.Fatal(err)
	}
	if e := m.Reload(); e == nil || m.Engine() != before {
		t.Fatal("misspelled role published")
	}
}

func TestAtomicPolicyReload(t *testing.T) {
	rd, ed := t.TempDir(), t.TempDir()
	write := func(dir, file, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	route := "endpoints:\n  - {id: team, url: 'https://*.corp.example/team/ask', format: openai-chat}\n"
	write(ed, "team.yaml", route)
	m, err := NewWithEndpoints(rd, false, ed, false)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://llm.corp.example/team/ask")
	previous := m.Snapshot()
	write(rd, "policy.yaml", string(doc("{id: email, override: true, action: disabled}")))
	write(ed, "team.yaml", route+"  - {id: conflict, url: 'https://llm.corp.example/team/*', format: claude}\n")
	if m.Reload() == nil || m.Snapshot() != previous {
		t.Fatal("published a conflicting set")
	}
	started := make(chan struct{})
	resume := make(chan struct{})
	done := make(chan bool)
	go func() {
		p := m.Snapshot()
		close(started)
		<-resume
		e, _ := p.Endpoints.Match(u)
		done <- e.Format == "openai-chat" && strings.Contains(p.RuleYAML["email"], "action: enforce")
	}()
	<-started
	write(ed, "team.yaml", strings.ReplaceAll(route, "openai-chat", "openai-responses"))
	err = m.Reload()
	close(resume)
	oldOK := <-done
	if err != nil {
		t.Fatal(err)
	}
	p := m.Snapshot()
	e, ok := p.Endpoints.Match(u)
	if !oldOK || !ok || e.Format != "openai-responses" || !strings.Contains(p.RuleYAML["email"], "action: disabled") || previous.Revision == p.Revision || p.Engine != m.Engine() {
		t.Fatal("mixed or unversioned snapshot")
	}
	if err = m.Reload(); err != nil || p.Revision != m.Snapshot().Revision {
		t.Fatal("unstable revision", err)
	}
}

func TestConsoleSwitchPersists(t *testing.T) {
	dir := t.TempDir()
	// A project override of the same rule must not conflict with the switch.
	if e := os.WriteFile(filepath.Join(dir, "local.yaml"), doc("{id: email, override: true, action: disabled}"), 0600); e != nil {
		t.Fatal(e)
	}
	m, e := New(dir, false)
	if e != nil {
		t.Fatal(e)
	}
	before := m.Snapshot()
	if e = m.SetAction("email", "enforce"); e != nil {
		t.Fatal(e)
	}
	p := m.Snapshot()
	if p.Revision == before.Revision || !strings.Contains(p.RuleYAML["email"], "action: enforce") || p.Configured["email"] != "disabled" {
		t.Fatalf("switch not applied: %v", p.Configured)
	}
	// The switch survives SIGHUP and a restart.
	if e = m.Reload(); e != nil || !strings.Contains(m.Snapshot().RuleYAML["email"], "action: enforce") {
		t.Fatal("lost on reload", e)
	}
	again, e := New(dir, false)
	if e != nil || again.Snapshot().Revision != p.Revision {
		t.Fatal("lost on restart", e)
	}
	// Returning to the file-defined action drops the entry.
	if e = m.SetAction("email", "disabled"); e != nil || len(m.Snapshot().Configured) != 0 {
		t.Fatal(e, m.Snapshot().Configured)
	}
	if _, err := os.Stat(filepath.Join(dir, RulesFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("an empty console layer left its file")
	}
	if e = m.SetAction("absent", "enforce"); !errors.Is(e, ErrUnknownRule) {
		t.Fatal(e)
	}
	if e = m.SetAction("email", "maybe"); e == nil {
		t.Fatal("invalid action accepted")
	}
	// A broken file fails the reload and keeps the running catalog.
	current := m.Snapshot()
	if e = os.WriteFile(filepath.Join(dir, ActionsFile), []byte(`{"version":1,"actions":{"email":"maybe"}}`), 0600); e != nil {
		t.Fatal(e)
	}
	if m.Reload() == nil || m.Snapshot() != current {
		t.Fatal("broken actions accepted")
	}
	os.Remove(filepath.Join(dir, ActionsFile))
	if e = os.WriteFile(filepath.Join(dir, RulesFile), doc("{id: email, override: true, action: maybe}"), 0600); e != nil {
		t.Fatal(e)
	}
	if m.Reload() == nil || m.Snapshot() != current {
		t.Fatal("broken console file accepted")
	}
}

func TestEveryRuleCanBeEnabled(t *testing.T) {
	c, e := catalog.LoadLayers(rules.FS, nil)
	if e != nil {
		t.Fatal(e)
	}
	actions := map[string]string{}
	for _, r := range c.Rules {
		actions[string(r.ID)] = "enforce"
	}
	dir := t.TempDir()
	raw, _ := json.Marshal(map[string]any{"version": 1, "actions": actions})
	if e = os.WriteFile(filepath.Join(dir, ActionsFile), raw, 0600); e != nil {
		t.Fatal(e)
	}
	m, e := New(dir, false)
	if e != nil {
		t.Fatal(e)
	}
	// The legacy switches file is folded into the console layer and removed.
	if _, e = os.Stat(filepath.Join(dir, ActionsFile)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("legacy file kept", e)
	}
	for _, r := range c.Rules {
		if !strings.Contains(m.Snapshot().RuleYAML[r.ID], "action: enforce") {
			t.Fatal(r.ID)
		}
	}
	again, e := New(dir, false)
	if e != nil || again.Snapshot().Revision != m.Snapshot().Revision {
		t.Fatal("migration not persisted", e)
	}
}

// Guard is compare-and-apply: while f runs no catalog change can be
// published, and a stale expected revision refuses f.
func TestGuardHoldsCatalogChanges(t *testing.T) {
	m, err := New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	rev := m.Snapshot().Revision
	if err := m.Guard("stale", func(string) error { t.Fatal("ran on a stale revision"); return nil }); !errors.Is(err, ErrRevisionChanged) {
		t.Fatal(err)
	}
	inside, release, switched := make(chan struct{}), make(chan struct{}), make(chan string)
	go func() {
		_ = m.Guard(rev, func(seen string) error {
			close(inside)
			<-release
			if seen != rev || m.Snapshot().Revision != rev {
				t.Error("catalog changed under the guard")
			}
			return nil
		})
	}()
	<-inside
	go func() {
		var applied string
		_ = m.SetActionsFor([]domain.RuleID{"email"}, domain.Observe, 0, Audit{ExpectedRevision: rev, Applied: &applied})
		switched <- applied
	}()
	select {
	case <-switched:
		t.Fatal("a change was published while the guard held the catalog")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if applied := <-switched; applied == "" || applied == rev || applied != m.Snapshot().Revision {
		t.Fatalf("applied revision %q, current %q", applied, m.Snapshot().Revision)
	}
	// The reload compares and reloads under one lock.
	if err := m.ReloadAudited(Audit{ExpectedRevision: rev}); !errors.Is(err, ErrRevisionChanged) {
		t.Fatal("stale reload:", err)
	}
	var applied string
	if err := m.ReloadAudited(Audit{ExpectedRevision: m.Snapshot().Revision, Applied: &applied}); err != nil || applied != m.Snapshot().Revision {
		t.Fatal(err, applied)
	}
}
