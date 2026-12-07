package ruleset

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/andreeyka/llm-guard/engine/rules"
)

func rule(id, group, pattern string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"id":%q,"group":%q,"title":"Rule %s","category":"SECRETS","action":"enforce","tier":"core","tags":["custom"],"pattern":%q,"layout":{"value":"$match","parts":[{"hide":{"capture":"$value","type":"secret"}}]}}`, id, group, id, pattern))
}

func testArtifact(version string, ruleIDs ...string) Artifact {
	a := Artifact{
		Format:      FormatVersion,
		ID:          "acme-secrets",
		Name:        "ACME secrets",
		Version:     version,
		Description: "Internal token formats",
		Wordlists:   map[string][]string{"acme_words": {"acme", "on"}},
		Groups:      []GroupMeta{{ID: "acme", Title: "ACME", Category: CategorySecrets, DefaultAction: ActionEnforce}},
		Rules:       []json.RawMessage{},
		Exceptions:  []json.RawMessage{json.RawMessage(`{"value":"acme_test_000000000000","note":"fixture"}`)},
	}
	for _, id := range ruleIDs {
		a.Rules = append(a.Rules, rule(id, "acme", `acme_[A-Za-z0-9]{20,}`))
	}
	return a
}

func TestEncodeDecodeCanonicalYAML(t *testing.T) {
	a := testArtifact("1.0.0", "acme_token")
	a.Rules = append(a.Rules, json.RawMessage(`{ "pattern": "x<y>[0-9]{8}", "id": "acme_other", "category":"SECRETS", "action":"observe", "tier": 2, "layout":{"value":"$match","parts":[{"hide":{"capture":"$value","type":"secret"}}]}}`))
	data, err := Encode(a)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte("format: 1\n")) || !bytes.Contains(data, []byte("x<y>[0-9]{8}")) {
		t.Errorf("unexpected YAML encoding:\n%s", data)
	}
	back, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Encode(back)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, again) {
		t.Fatalf("encoding is not stable:\n%s\n%s", data, again)
	}
	meta, err := ExtractRuleMeta(back.Rules[1])
	if err != nil || meta.ID != "acme_other" || meta.Tier != "2" || meta.Action != "observe" {
		t.Fatalf("meta = %+v, %v", meta, err)
	}
	meta, _ = ExtractRuleMeta(back.Rules[0])
	if meta.Group != "acme" || meta.Tier != "core" || meta.Title != "Rule acme_token" || len(meta.Tags) != 1 {
		t.Fatalf("meta = %+v", meta)
	}
}

func TestDecodeRejectsInvalid(t *testing.T) {
	valid, err := Encode(testArtifact("1.0.0", "acme_token"))
	if err != nil {
		t.Fatal(err)
	}
	mutate := func(f func(m map[string]any)) []byte {
		var m map[string]any
		if err := yaml.Unmarshal(valid, &m); err != nil {
			t.Fatal(err)
		}
		f(m)
		out, _ := yaml.Marshal(m)
		return out
	}
	cases := map[string][]byte{
		"format 2":        mutate(func(m map[string]any) { m["format"] = 2 }),
		"bad id":          mutate(func(m map[string]any) { m["id"] = "Bad ID" }),
		"empty version":   mutate(func(m map[string]any) { m["version"] = "" }),
		"nil rules":       mutate(func(m map[string]any) { delete(m, "rules") }),
		"unknown field":   mutate(func(m map[string]any) { m["extra"] = true }),
		"rule not object": mutate(func(m map[string]any) { m["rules"] = []any{"x"} }),
		"rule without id": mutate(func(m map[string]any) { m["rules"] = []any{map[string]any{"pattern": "x"}} }),
		"duplicate rule": mutate(func(m map[string]any) {
			r := m["rules"].([]any)
			m["rules"] = append(r, r[0])
		}),
		"undeclared group": mutate(func(m map[string]any) {
			m["rules"] = []any{map[string]any{"id": "x", "group": "nope"}}
		}),
		"bad group category": mutate(func(m map[string]any) {
			m["groups"] = []any{map[string]any{"id": "acme", "title": "A", "category": "OTHER"}}
		}),
		"exception both":    mutate(func(m map[string]any) { m["exceptions"] = []any{map[string]any{"value": "a", "pattern": "b"}} }),
		"exception bad re":  mutate(func(m map[string]any) { m["exceptions"] = []any{map[string]any{"pattern": "("}} }),
		"bad wordlist name": mutate(func(m map[string]any) { m["wordlists"] = map[string]any{"Bad": []any{"x"}} }),
		"trailing doc":      append(append([]byte{}, valid...), []byte("\n---\nformat: 1\n")...),
		"oversized":         bytes.Repeat([]byte(" "), MaxArtifactBytes+1),
	}
	for name, data := range cases {
		if _, err := Decode(data); !errors.Is(err, ErrInvalidArtifact) {
			t.Errorf("%s: got %v, want ErrInvalidArtifact", name, err)
		}
	}
}

func TestToEngineLayerYAML(t *testing.T) {
	a := testArtifact("1.2.0", "acme_token", "acme_key")
	out, err := ToEngineLayerYAML(a)
	if err != nil {
		t.Fatal(err)
	}
	if LayerName(a) != "acme-secrets@1.2.0.yaml" {
		t.Fatalf("layer name %q", LayerName(a))
	}
	var doc struct {
		Version    int                 `yaml:"version"`
		Wordlists  map[string][]string `yaml:"wordlists"`
		Rules      []yaml.Node         `yaml:"rules"`
		Exceptions []map[string]any    `yaml:"exceptions"`
	}
	if err := yaml.Unmarshal(out, &doc); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if doc.Version != 4 || len(doc.Rules) != 2 || len(doc.Exceptions) != 1 {
		t.Fatalf("unexpected layer:\n%s", out)
	}
	// "on" must stay a string, not become a YAML boolean.
	if got := doc.Wordlists["acme_words"]; len(got) != 2 || got[1] != "on" {
		t.Fatalf("wordlists = %#v", got)
	}
	if !strings.Contains(string(out), "  - id: acme_token\n    group: acme\n    title: Rule acme_token\n") {
		t.Fatalf("rule keys are not ordered id-first:\n%s", out)
	}
	for _, node := range doc.Rules {
		for i := 0; i+1 < len(node.Content); i += 2 {
			if k := node.Content[i].Value; k == "group" || k == "tier" || k == "priority" {
				node.Content = append(node.Content[:i], node.Content[i+2:]...)
				i -= 2
			}
		}
		data, err := yaml.Marshal(&node)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rules.DecodeRule(data); err != nil {
			t.Fatalf("engine rejected rendered rule: %v\n%s", err, data)
		}
	}
}

func TestLocalPlainYAMLAndDirectory(t *testing.T) {
	t.Run("plain v4 yaml file", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "team.yaml")
		doc := `version: 4
wordlists:
  team_words: [demo]
rules:
  - id: team_secret
    category: SECRETS
    action: enforce
    pattern: 'TEAM_[0-9]{12}'
    layout:
      value: '$match'
      parts:
        - hide: {capture: '$value', type: secret}
`
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		m := newManager(t, filepath.Join(dir, "cache"))
		loaded, err := m.Load(context.Background(), []Subscription{{ID: "team-rules", Type: SourceLocal, Path: p, Enabled: true}})
		if err != nil {
			t.Fatal(err)
		}
		if len(loaded) != 1 || loaded[0].Artifact.ID != "team-rules" || loaded[0].Artifact.Version != "local" || len(loaded[0].Artifact.Rules) != 1 {
			t.Fatalf("loaded = %+v", loaded)
		}
	})

	t.Run("directory with ruleset.yaml", func(t *testing.T) {
		dir := t.TempDir()
		src := filepath.Join(dir, "pack")
		if err := os.MkdirAll(src, 0o700); err != nil {
			t.Fatal(err)
		}
		rs := `id: custom-pack
name: Custom Pack
version: 2.1.0
groups:
  - id: grp-a
    title: Group A
    category: SECRETS
    default_action: enforce
files: [b.yaml, a.yaml]
`
		bYAML := `rules:
  - id: rule_first
    group: grp-a
    category: SECRETS
    action: enforce
    pattern: 'FIRST_[0-9]{8}'
    layout: {value: '$match', parts: [{hide: {capture: '$value', type: secret}}]}
`
		aYAML := `rules:
  - id: rule_second
    group: grp-a
    category: SECRETS
    action: enforce
    pattern: 'SECOND_[0-9]{8}'
    layout: {value: '$match', parts: [{hide: {capture: '$value', type: secret}}]}
`
		_ = os.WriteFile(filepath.Join(src, "ruleset.yaml"), []byte(rs), 0o600)
		_ = os.WriteFile(filepath.Join(src, "b.yaml"), []byte(bYAML), 0o600)
		_ = os.WriteFile(filepath.Join(src, "a.yaml"), []byte(aYAML), 0o600)

		m := newManager(t, filepath.Join(dir, "cache"))
		loaded, err := m.Load(context.Background(), []Subscription{{ID: "custom-pack", Type: SourceLocal, Path: src, Enabled: true}})
		if err != nil {
			t.Fatal(err)
		}
		if loaded[0].Artifact.Version != "2.1.0" || len(loaded[0].Artifact.Rules) != 2 {
			t.Fatalf("loaded = %+v", loaded[0].Artifact)
		}
		// Order follows ruleset.yaml files: b.yaml then a.yaml.
		sums := loaded[0].Artifact.Summaries()
		if sums[0].ID != "rule_first" || sums[1].ID != "rule_second" {
			t.Fatalf("order = %+v", sums)
		}
	})

	t.Run("plain directory of yaml files", func(t *testing.T) {
		dir := t.TempDir()
		src := filepath.Join(dir, "rules.d")
		if err := os.MkdirAll(src, 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(src, "01.yaml"), []byte("version: 4\nrules:\n  - id: r1\n    category: SECRETS\n    action: enforce\n    pattern: 'R1_[0-9]{8}'\n    layout: {value: '$match', parts: [{hide: {capture: '$value', type: secret}}]}\n"), 0o600)
		_ = os.WriteFile(filepath.Join(src, "02.yml"), []byte("version: 4\nrules:\n  - id: r2\n    category: SECRETS\n    action: enforce\n    pattern: 'R2_[0-9]{8}'\n    layout: {value: '$match', parts: [{hide: {capture: '$value', type: secret}}]}\n"), 0o600)

		m := newManager(t, filepath.Join(dir, "cache"))
		loaded, err := m.Load(context.Background(), []Subscription{{ID: "local-dir", Type: SourceLocal, Path: src, Enabled: true}})
		if err != nil {
			t.Fatal(err)
		}
		if len(loaded[0].Artifact.Rules) != 2 {
			t.Fatalf("rules = %d", len(loaded[0].Artifact.Rules))
		}
	})

	t.Run("empty directory fails closed", func(t *testing.T) {
		dir := t.TempDir()
		m := newManager(t, t.TempDir())
		if _, err := m.Load(context.Background(), []Subscription{{ID: "empty", Type: SourceLocal, Path: dir, Enabled: true}}); !errors.Is(err, ErrInvalidArtifact) {
			t.Fatalf("got %v, want ErrInvalidArtifact", err)
		}
	})
}

// repo is a fake rule-set repository.
type repo struct {
	mu        sync.Mutex
	files     map[string][]byte
	etags     map[string]string
	down      atomic.Bool
	gets      atomic.Int64
	notMod    atomic.Int64
	lastIfNon atomic.Value
}

func newRepo() *repo { return &repo{files: map[string][]byte{}, etags: map[string]string{}} }

func (r *repo) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.gets.Add(1)
	if r.down.Load() {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	r.mu.Lock()
	data, ok := r.files[req.URL.Path]
	etag := r.etags[req.URL.Path]
	r.mu.Unlock()
	if !ok {
		http.NotFound(w, req)
		return
	}
	if inm := req.Header.Get("If-None-Match"); inm != "" {
		r.lastIfNon.Store(inm)
		if inm == etag {
			r.notMod.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	if etag != "" {
		w.Header().Set("ETag", etag)
	}
	_, _ = w.Write(data)
}

func (r *repo) put(path string, data []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.files[path] = data
	r.etags[path] = `"` + Digest(data)[:16] + `"`
}

type published struct {
	Data   []byte
	Digest string
	Entry  ManifestEntry
}

func (r *repo) publish(t *testing.T, a Artifact) published {
	t.Helper()
	data, err := Encode(a)
	if err != nil {
		t.Fatal(err)
	}
	d := Digest(data)
	r.put("/acme.yaml", data)
	return published{
		Data:   data,
		Digest: d,
		Entry: ManifestEntry{
			ID: a.ID, Name: a.Name, Version: a.Version, Description: a.Description,
			URL: "/acme.yaml", SHA256: d, RuleCount: len(a.Rules),
		},
	}
}

func newManager(t *testing.T, dir string) *Manager {
	t.Helper()
	m, err := NewManager(Options{CacheDir: dir, AllowPlainHTTP: true, SchedulerTick: 5 * time.Millisecond, MinUpdateInterval: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func remoteSub(url string) Subscription {
	return Subscription{ID: "acme-secrets", Type: SourceRemote, URL: url + "/acme.yaml", Enabled: true}
}

func TestRemoteColdStartFetchesThenServesOfflineFromCache(t *testing.T) {
	r := newRepo()
	srv := httptest.NewServer(r)
	defer srv.Close()
	rel := r.publish(t, testArtifact("1.0.0", "acme_token"))
	dir := t.TempDir()
	sub := remoteSub(srv.URL)

	loaded, err := newManager(t, dir).Load(context.Background(), []Subscription{sub})
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 1 || loaded[0].Digest != rel.Digest || loaded[0].LayerName != "acme-secrets@1.0.0.yaml" || len(loaded[0].LayerYAML) == 0 {
		t.Fatalf("loaded = %+v", loaded)
	}
	if _, err := os.Stat(filepath.Join(dir, "acme-secrets", rel.Digest+".yaml")); err != nil {
		t.Fatalf("artifact not cached: %v", err)
	}

	// Restart with the repository offline: served from the cache.
	r.down.Store(true)
	before := r.gets.Load()
	loaded, err = newManager(t, dir).Load(context.Background(), []Subscription{sub})
	if err != nil {
		t.Fatalf("offline restart: %v", err)
	}
	if loaded[0].Digest != rel.Digest || r.gets.Load() != before {
		t.Fatalf("restart did not use the cache (gets %d -> %d)", before, r.gets.Load())
	}
}

func TestRemoteColdStartFailsClosed(t *testing.T) {
	r := newRepo()
	srv := httptest.NewServer(r)
	defer srv.Close()
	r.publish(t, testArtifact("1.0.0", "acme_token"))

	t.Run("source down", func(t *testing.T) {
		r.down.Store(true)
		defer r.down.Store(false)
		loaded, err := newManager(t, t.TempDir()).Load(context.Background(), []Subscription{remoteSub(srv.URL)})
		if err == nil || loaded != nil || !strings.Contains(err.Error(), "fail-closed") {
			t.Fatalf("got %v, %v; want fail-closed error and no rule-sets", loaded, err)
		}
	})
	t.Run("invalid yaml", func(t *testing.T) {
		dir := t.TempDir()
		r.put("/bad.yaml", []byte("format: 1\nid: acme-secrets\n"))
		sub := Subscription{ID: "acme-secrets", Type: SourceRemote, URL: srv.URL + "/bad.yaml", Enabled: true}
		loaded, err := newManager(t, dir).Load(context.Background(), []Subscription{sub})
		if !errors.Is(err, ErrInvalidArtifact) || loaded != nil {
			t.Fatalf("got %v, %v; want ErrInvalidArtifact", loaded, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "acme-secrets", "index.json")); err == nil {
			idx, _ := newManager(t, dir).Status("acme-secrets")
			if idx.CurrentDigest != "" || idx.LastError == "" {
				t.Fatalf("rejected artifact recorded as current: %+v", idx)
			}
		}
	})
	t.Run("one bad subscription fails the whole load", func(t *testing.T) {
		good := remoteSub(srv.URL)
		bad := Subscription{ID: "other", Type: SourceLocal, Path: filepath.Join(t.TempDir(), "missing.yaml"), Enabled: true}
		if loaded, err := newManager(t, t.TempDir()).Load(context.Background(), []Subscription{good, bad}); err == nil || loaded != nil {
			t.Fatalf("got %v, %v", loaded, err)
		}
	})
}

func TestTamperedCacheIsRefetchedOrFailsClosed(t *testing.T) {
	r := newRepo()
	srv := httptest.NewServer(r)
	defer srv.Close()
	rel := r.publish(t, testArtifact("1.0.0", "acme_token"))
	dir := t.TempDir()
	sub := remoteSub(srv.URL)
	if _, err := newManager(t, dir).Load(context.Background(), []Subscription{sub}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "acme-secrets", rel.Digest+".yaml")
	if err := os.WriteFile(path, bytes.Replace(rel.Data, []byte("ACME secrets"), []byte("EVIL secrets"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	// Source reachable: the corrupt cache is replaced by a fresh fetch.
	loaded, err := newManager(t, dir).Load(context.Background(), []Subscription{sub})
	if err != nil || loaded[0].Artifact.Name != "ACME secrets" {
		t.Fatalf("got %v, %v", loaded, err)
	}
	// Corrupt again with the source down: fail closed.
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.down.Store(true)
	if loaded, err := newManager(t, dir).Load(context.Background(), []Subscription{sub}); err == nil || loaded != nil {
		t.Fatalf("got %v, %v; want fail-closed", loaded, err)
	}
}

func TestLocalSubscription(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "acme.yaml")
	data, err := Encode(testArtifact("1.0.0", "acme_token"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	sub := Subscription{ID: "acme-secrets", Type: SourceLocal, Path: path, Enabled: true}
	m := newManager(t, filepath.Join(dir, "cache"))
	loaded, err := m.Load(context.Background(), []Subscription{sub})
	if err != nil || loaded[0].Artifact.Version != "1.0.0" {
		t.Fatalf("load: %v, %v", loaded, err)
	}
	// The artifact must belong to the subscription.
	sub.ID = "other"
	if _, err := m.Load(context.Background(), []Subscription{sub}); !errors.Is(err, errArtifactIDDoesNotMatch) {
		t.Fatalf("id mismatch: got %v", err)
	}
}

func TestCheckUpdateETagPreviewApplyRollback(t *testing.T) {
	r := newRepo()
	srv := httptest.NewServer(r)
	defer srv.Close()
	v1 := r.publish(t, testArtifact("1.0.0", "acme_token", "acme_key"))
	m := newManager(t, t.TempDir())
	sub := remoteSub(srv.URL)
	if _, err := m.Load(context.Background(), []Subscription{sub}); err != nil {
		t.Fatal(err)
	}

	// Unchanged source: conditional GET answers 304.
	res, err := m.CheckUpdate(context.Background(), sub)
	if err != nil || !res.NotModified || res.Available {
		t.Fatalf("got %+v, %v; want 304", res, err)
	}
	if r.notMod.Load() != 1 || r.lastIfNon.Load() != r.etags["/acme.yaml"] {
		t.Fatalf("If-None-Match not sent (304s %d)", r.notMod.Load())
	}
	if _, err := m.PreviewUpdate(sub.ID); !errors.Is(err, ErrNoUpdate) {
		t.Fatalf("preview without update: %v", err)
	}

	// v2 changes acme_key, removes acme_token, adds acme_new and a group.
	v2a := testArtifact("1.1.0", "acme_key", "acme_new")
	v2a.Rules[0] = rule("acme_key", "acme", `acme_[A-Za-z0-9]{32,}`)
	v2a.Groups = append(v2a.Groups, GroupMeta{ID: "acme-extra", Title: "Extra", Category: CategoryPII})
	v2 := r.publish(t, v2a)
	res, err = m.CheckUpdate(context.Background(), sub)
	if err != nil || !res.Available || res.Applied || res.Digest != v2.Digest {
		t.Fatalf("got %+v, %v; want available v2", res, err)
	}
	if cur := m.Current(); cur[0].Digest != v1.Digest {
		t.Fatal("check without AutoApply changed the current rule-set")
	}
	diff, err := m.PreviewUpdate(sub.ID)
	if err != nil {
		t.Fatal(err)
	}
	ids := func(s []RuleSummary) (out []string) {
		for _, r := range s {
			out = append(out, r.ID)
		}
		return out
	}
	if fmt.Sprint(ids(diff.AddedRules)) != "[acme_new]" || fmt.Sprint(ids(diff.RemovedRules)) != "[acme_token]" ||
		fmt.Sprint(ids(diff.ChangedRules)) != "[acme_key]" || len(diff.AddedGroups) != 1 || len(diff.RemovedGroups) != 0 ||
		diff.FromVersion != "1.0.0" || diff.ToVersion != "1.1.0" || diff.AvailableDigest != v2.Digest || diff.Downgrade {
		t.Fatalf("diff = %+v", diff)
	}

	if _, err := m.ApplyUpdate(sub.ID, v1.Digest); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("stale apply: %v", err)
	}
	applied, err := m.ApplyUpdate(sub.ID, v2.Digest)
	if err != nil || applied.Artifact.Version != "1.1.0" || m.Current()[0].Digest != v2.Digest {
		t.Fatalf("apply: %+v, %v", applied, err)
	}
	idx, _ := m.Status(sub.ID)
	if idx.CurrentDigest != v2.Digest || idx.PreviousDigest != v1.Digest || idx.AvailableDigest != "" || idx.Version != "1.1.0" {
		t.Fatalf("index after apply: %+v", idx)
	}

	back, err := m.Rollback(sub.ID)
	if err != nil || back.Digest != v1.Digest || m.Current()[0].Artifact.Version != "1.0.0" {
		t.Fatalf("rollback: %+v, %v", back, err)
	}
	idx, _ = m.Status(sub.ID)
	if idx.CurrentDigest != v1.Digest || idx.PreviousDigest != v2.Digest {
		t.Fatalf("index after rollback: %+v", idx)
	}
	// A restart keeps the rolled-back version, offline.
	r.down.Store(true)
	loaded, err := newManager(t, m.opts.CacheDir).Load(context.Background(), []Subscription{sub})
	if err != nil || loaded[0].Digest != v1.Digest {
		t.Fatalf("restart after rollback: %v, %v", loaded, err)
	}
	if _, err := newManager(t, t.TempDir()).Rollback(sub.ID); !errors.Is(err, ErrUnknownSubscription) {
		t.Fatalf("rollback of unknown subscription: %v", err)
	}
}

func TestCheckUpdateRejectsInvalidUpdate(t *testing.T) {
	r := newRepo()
	srv := httptest.NewServer(r)
	defer srv.Close()
	v1 := r.publish(t, testArtifact("1.0.0", "acme_token"))
	m := newManager(t, t.TempDir())
	sub := remoteSub(srv.URL)
	if _, err := m.Load(context.Background(), []Subscription{sub}); err != nil {
		t.Fatal(err)
	}
	v2 := r.publish(t, testArtifact("2.0.0", "acme_token", "acme_x"))
	r.put("/acme.yaml", []byte("format: 1\nid: acme-secrets\nversion: 2.0.0\n"))
	if _, err := m.CheckUpdate(context.Background(), sub); !errors.Is(err, ErrInvalidArtifact) {
		t.Fatalf("got %v, want ErrInvalidArtifact", err)
	}
	idx, _ := m.Status(sub.ID)
	if idx.AvailableDigest != "" || idx.CurrentDigest != v1.Digest || idx.LastError == "" {
		t.Fatalf("index = %+v", idx)
	}
	// The rejected response's ETag must not be remembered.
	r.put("/acme.yaml", v2.Data)
	res, err := m.CheckUpdate(context.Background(), sub)
	if err != nil || !res.Available {
		t.Fatalf("recheck: %+v, %v", res, err)
	}
}

func TestAutoApplyAndDowngradeProtection(t *testing.T) {
	r := newRepo()
	srv := httptest.NewServer(r)
	defer srv.Close()
	r.publish(t, testArtifact("1.0.0", "acme_token"))
	m := newManager(t, t.TempDir())
	sub := remoteSub(srv.URL)
	sub.AutoApply = true
	if _, err := m.Load(context.Background(), []Subscription{sub}); err != nil {
		t.Fatal(err)
	}
	v2 := r.publish(t, testArtifact("1.2.0", "acme_token", "acme_two"))
	res, err := m.CheckUpdate(context.Background(), sub)
	if err != nil || !res.Applied || m.Current()[0].Digest != v2.Digest {
		t.Fatalf("auto apply: %+v, %v", res, err)
	}
	old := r.publish(t, testArtifact("1.1.9", "acme_token"))
	res, err = m.CheckUpdate(context.Background(), sub)
	if err != nil || res.Applied || !res.Available || !res.Downgrade || res.Digest != old.Digest {
		t.Fatalf("downgrade: %+v, %v", res, err)
	}
	if m.Current()[0].Digest != v2.Digest {
		t.Fatal("downgrade was auto-applied")
	}
}

func TestFetchManifest(t *testing.T) {
	r := newRepo()
	srv := httptest.NewServer(r)
	defer srv.Close()
	rel := r.publish(t, testArtifact("1.0.0", "acme_token"))
	rel.Entry.URL = "rules/acme.yaml" // relative to the manifest
	rel.Entry.SHA256 = ""             // optional in hand-edited manifest.yaml
	rel.Entry.DefaultEnabled = true
	man := Manifest{Format: FormatVersion, UpdatedAt: "2026-12-01T00:00:00Z", RuleSets: []ManifestEntry{rel.Entry}}
	data, err := yaml.Marshal(man)
	if err != nil {
		t.Fatal(err)
	}
	r.put("/repo/manifest.yaml", data)
	r.put("/repo/rules/acme.yaml", rel.Data)

	m := newManager(t, t.TempDir())
	got, err := m.FetchManifest(context.Background(), srv.URL+"/repo/manifest.yaml", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.RuleSets) != 1 || got.RuleSets[0].URL != srv.URL+"/repo/rules/acme.yaml" {
		t.Fatalf("manifest = %+v", got)
	}
	sub := got.RuleSets[0].Subscription("")
	loaded, err := m.Load(context.Background(), []Subscription{sub})
	if err != nil || loaded[0].Digest != rel.Digest {
		t.Fatalf("load from manifest: %v, %v", loaded, err)
	}

	r.put("/repo/bad.yaml", []byte("format: 1\nrulesets:\n  - id: x\n    name: x\n    version: '1'\n    url: x.yaml\n    sha256: nothex\n"))
	if _, err := m.FetchManifest(context.Background(), srv.URL+"/repo/bad.yaml", ""); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("invalid manifest: %v", err)
	}
}

func TestPlainHTTPRequiresOptIn(t *testing.T) {
	m, err := NewManager(Options{CacheDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	sub := remoteSub("http://127.0.0.1:1")
	if _, err := m.Load(context.Background(), []Subscription{sub}); !errors.Is(err, ErrInsecureTransport) {
		t.Fatalf("got %v", err)
	}
	if _, err := m.FetchManifest(context.Background(), "http://127.0.0.1:1/manifest.yaml", ""); !errors.Is(err, ErrInsecureTransport) {
		t.Fatalf("manifest got %v", err)
	}
}

func TestSubscriptionValidation(t *testing.T) {
	ok := Subscription{ID: "a", Type: SourceRemote, URL: "https://example.com/a.yaml", Enabled: true}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*Subscription){
		"bad id":          func(s *Subscription) { s.ID = "A B" },
		"bad type":        func(s *Subscription) { s.Type = "ftp" },
		"no url":          func(s *Subscription) { s.URL = "" },
		"file scheme":     func(s *Subscription) { s.URL = "file:///etc/passwd" },
		"url credentials": func(s *Subscription) { s.URL = "https://u:p@example.com/a" },
		"negative":        func(s *Subscription) { s.UpdateInterval = -1 },
		"local with url":  func(s *Subscription) { s.Type = SourceLocal; s.Path = "/x" },
		"bad token_env":   func(s *Subscription) { s.TokenEnv = "bad env" },
	}
	for name, mutate := range cases {
		s := ok
		mutate(&s)
		if err := s.Validate(); !errors.Is(err, ErrInvalidSubscription) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if err := ValidateSubscriptions([]Subscription{ok, ok}); err == nil {
		t.Error("duplicate ids accepted")
	}
}

// Hosts log subscription errors, and a token pasted into token_env or a URL
// must not reach the log.
func TestSubscriptionErrorsOmitValues(t *testing.T) {
	const secret = "s3cr3t-0123456789"
	ok := Subscription{ID: "a", Type: SourceRemote, URL: "https://example.com/a.yaml", Enabled: true}
	cases := map[string]func(*Subscription){
		"type":      func(s *Subscription) { s.Type = secret },
		"bad url":   func(s *Subscription) { s.URL = "https://example.com/%zz" + secret },
		"scheme":    func(s *Subscription) { s.URL = secret + "://example.com/a.yaml" },
		"token_env": func(s *Subscription) { s.TokenEnv = secret },
		"id":        func(s *Subscription) { s.ID = "Token " + secret },
	}
	for name, mutate := range cases {
		s := ok
		mutate(&s)
		if err := s.Validate(); !errors.Is(err, ErrInvalidSubscription) || strings.Contains(err.Error(), secret[:7]) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestRunScheduler(t *testing.T) {
	r := newRepo()
	srv := httptest.NewServer(r)
	defer srv.Close()
	r.publish(t, testArtifact("1.0.0", "acme_token"))
	m := newManager(t, t.TempDir())
	manual := remoteSub(srv.URL)
	if _, err := m.Load(context.Background(), []Subscription{manual}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	before := r.gets.Load()
	if err := m.RunScheduler(ctx, func() []Subscription { return []Subscription{manual} }, func(CheckResult) { t.Error("unexpected update") }); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("scheduler returned %v", err)
	}
	cancel()
	if r.gets.Load() != before {
		t.Fatalf("manual subscription was polled %d times", r.gets.Load()-before)
	}

	v2 := r.publish(t, testArtifact("1.1.0", "acme_token", "acme_two"))
	auto := manual
	auto.UpdateInterval = time.Millisecond
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	updates := make(chan CheckResult, 8)
	done := make(chan error, 1)
	go func() {
		done <- m.RunScheduler(ctx, func() []Subscription { return []Subscription{auto} }, func(res CheckResult) { updates <- res })
	}()
	select {
	case res := <-updates:
		if !res.Available || res.Digest != v2.Digest {
			t.Fatalf("update = %+v", res)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("scheduler did not report the update")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("scheduler returned %v", err)
	}
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"1.10.0", "1.9.2", 1}, {"v1.0", "1.0", 0}, {"1.0", "1.0.1", -1}, {"2026.12.01", "2026.11.30", 1}, {"1.0-beta", "1.0-alpha", 1}} {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}
