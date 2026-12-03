package policystore

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/andreeyka/llm-guard/console/internal/sqlitefile"
	"github.com/andreeyka/llm-guard/console/ruleset"
)

var ctx = context.Background()

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func openStore(t *testing.T) (*Store, string, *clock) {
	t.Helper()
	c := &clock{now: time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "policy.db")
	s, err := Open(path, WithClock(c.Now))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, path, c
}

func prepareRawSQLite(t *testing.T, name string, stmts ...string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	abs, err := sqlitefile.Prepare(path, false)
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open(sqlitefile.Driver, sqlitefile.URI(abs, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	return path
}

func TestOpenSeedsDefaultPolicy(t *testing.T) {
	s, path, c := openStore(t)
	cur, err := s.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if cur.Version != 1 {
		t.Fatalf("version = %d, want 1", cur.Version)
	}
	if !cur.UpdatedAt.Equal(c.Now()) {
		t.Fatalf("updated_at = %v, want %v", cur.UpdatedAt, c.Now())
	}
	if cur.Policy.SchemaVersion != SchemaVersion || SchemaVersion != 2 {
		t.Fatalf("schema_version = %d (const %d), want 2", cur.Policy.SchemaVersion, SchemaVersion)
	}
	if cur.Policy.Security != DefaultSecurity() {
		t.Fatalf("security = %+v, want %+v", cur.Policy.Security, DefaultSecurity())
	}

	// Pragmas.
	var mode string
	var fk, busy, count int
	if err := s.db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("journal_mode = %q, %v", mode, err)
	}
	if err := s.db.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk); err != nil || fk != 1 {
		t.Fatalf("foreign_keys = %d, %v", fk, err)
	}
	if err := s.db.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&busy); err != nil || busy != 5000 {
		t.Fatalf("busy_timeout = %d, %v", busy, err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM policy_state`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("policy_state count = %d, %v", count, err)
	}

	// Reopening does not reseed.
	if _, err := s.Update(ctx, 1, func(p *RuntimePolicy) error {
		p.GroupOverrides = map[string]string{"contacts": ActionObserve}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	cur, err = s2.Current(ctx)
	if err != nil || cur.Version != 2 || cur.Policy.GroupOverrides["contacts"] != ActionObserve {
		t.Fatalf("after reopen: %+v, %v", cur, err)
	}
}

func TestOpenRejectsLegacyV1Database(t *testing.T) {
	// Case 1: old policy_revisions table without policy_state.
	v1Path := prepareRawSQLite(t, "policy.db",
		`CREATE TABLE policy_revisions (rev INTEGER PRIMARY KEY, policy TEXT)`,
		`INSERT INTO policy_revisions (rev, policy) VALUES (1, '{"schema_version":1}')`,
	)
	if _, err := Open(v1Path); err == nil {
		t.Fatal("Open succeeded on legacy policy_revisions database, want error")
	} else if msg := strings.ToLower(err.Error()); !strings.Contains(msg, "schema") || !strings.Contains(msg, "policy.db") {
		t.Fatalf("legacy v1 error = %q, want mention of schema and policy.db", err.Error())
	}

	// Verify Open did not overwrite or add policy_state to the v1 database.
	db, err := sql.Open(sqlitefile.Driver, sqlitefile.URI(v1Path, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var tableCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='policy_state'`).Scan(&tableCount); err != nil {
		t.Fatal(err)
	}
	if tableCount != 0 {
		t.Fatalf("Open created policy_state on legacy v1 db")
	}

	// Case 2: policy_state row holding schema_version: 1.
	v1StatePath := prepareRawSQLite(t, "policy.db",
		`CREATE TABLE policy_state (id INTEGER PRIMARY KEY CHECK (id = 1), version INTEGER NOT NULL, updated_at TEXT NOT NULL, policy TEXT NOT NULL)`,
		`INSERT INTO policy_state (id, version, updated_at, policy) VALUES (1, 1, '2026-12-02T10:00:00Z', '{"schema_version":1,"security":{"provider_credentials":"allow","on_unsupported":"block","file_operations":"block","telemetry":"mask"}}')`,
	)
	if _, err := Open(v1StatePath); err == nil {
		t.Fatal("Open succeeded on policy_state with schema_version 1, want error")
	} else if msg := strings.ToLower(err.Error()); !strings.Contains(msg, "schema") || !strings.Contains(msg, "policy.db") {
		t.Fatalf("schema_version 1 error = %q, want mention of schema and policy.db", err.Error())
	}
}

func TestCorruptStateIsDetected(t *testing.T) {
	badJSONPath := prepareRawSQLite(t, "policy.db",
		`CREATE TABLE policy_state (id INTEGER PRIMARY KEY CHECK (id = 1), version INTEGER NOT NULL, updated_at TEXT NOT NULL, policy TEXT NOT NULL)`,
		`INSERT INTO policy_state (id, version, updated_at, policy) VALUES (1, 1, '2026-12-02T10:00:00Z', '{not-json')`,
	)
	if _, err := Open(badJSONPath); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("corrupt json: got %v, want ErrCorrupt", err)
	}

	badTimePath := prepareRawSQLite(t, "policy.db",
		`CREATE TABLE policy_state (id INTEGER PRIMARY KEY CHECK (id = 1), version INTEGER NOT NULL, updated_at TEXT NOT NULL, policy TEXT NOT NULL)`,
		`INSERT INTO policy_state (id, version, updated_at, policy) VALUES (1, 1, 'not-a-timestamp', '{"schema_version":2,"security":{"provider_credentials":"allow","on_unsupported":"block","file_operations":"block","telemetry":"mask"}}')`,
	)
	if _, err := Open(badTimePath); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("corrupt timestamp: got %v, want ErrCorrupt", err)
	}
}

func TestUpdateCASAndNoOp(t *testing.T) {
	s, _, c := openStore(t)

	c.Advance(time.Minute)
	st, err := s.Update(ctx, 1, func(p *RuntimePolicy) error {
		p.GroupOverrides = map[string]string{"contacts": ActionObserve}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != 2 || !st.UpdatedAt.Equal(c.Now()) || st.Policy.GroupOverrides["contacts"] != ActionObserve {
		t.Fatalf("updated state = %+v", st)
	}

	// Stale expectedVersion returns ErrConflict with ConflictError details.
	_, err = s.Update(ctx, 1, func(p *RuntimePolicy) error {
		p.Security.OnUnsupported = Pass
		return nil
	})
	var conflict *ConflictError
	if !errors.Is(err, ErrConflict) || !errors.As(err, &conflict) || conflict.Expected != 1 || conflict.Current != 2 {
		t.Fatalf("got %v, want ConflictError{1, 2}", err)
	}

	// No-op update (including empty map cleanup) leaves Version and UpdatedAt unchanged.
	prevTime := st.UpdatedAt
	c.Advance(5 * time.Minute)
	same, err := s.Update(ctx, 2, func(p *RuntimePolicy) error {
		p.RuleOverrides = map[string]string{}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if same.Version != 2 || !same.UpdatedAt.Equal(prevTime) {
		t.Fatalf("no-op modified state: %+v (want version 2 at %v)", same, prevTime)
	}

	// Callback error aborts the update.
	boom := errors.New("boom")
	if _, err := s.Update(ctx, 2, func(*RuntimePolicy) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("callback error: got %v, want boom", err)
	}
	if cur, err := s.Current(ctx); err != nil || cur.Version != 2 {
		t.Fatalf("after aborted update: %+v, %v", cur, err)
	}
}

func TestConcurrentUpdatesExactlyOneWins(t *testing.T) {
	s, _, _ := openStore(t)
	var wins, conflicts atomic.Int64
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := s.Update(ctx, 1, func(p *RuntimePolicy) error {
				p.Exceptions = append(p.Exceptions, PolicyException{ID: "e" + string(rune('a'+idx)), Value: "v", Enabled: true})
				return nil
			})
			switch {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, ErrConflict):
				conflicts.Add(1)
			default:
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	if wins.Load() != 1 || conflicts.Load() != 7 {
		t.Fatalf("wins %d conflicts %d, want 1 and 7", wins.Load(), conflicts.Load())
	}
}

func TestValidateFlatOverridesAndWildcard(t *testing.T) {
	for _, a := range []string{ActionEnforce, ActionObserve, ActionDisabled} {
		if !ValidAction(a) {
			t.Errorf("ValidAction(%q) = false, want true", a)
		}
	}
	for _, bad := range []string{"", "block", "mask", "yolo"} {
		if ValidAction(bad) {
			t.Errorf("ValidAction(%q) = true, want false", bad)
		}
	}
	for _, tel := range []string{TelemetryMask, TelemetryDrop, TelemetryBlock} {
		p := DefaultPolicy()
		p.Security.Telemetry = tel
		if err := Validate(p); err != nil {
			t.Errorf("Validate(telemetry=%q) = %v, want nil", tel, err)
		}
	}

	valid := DefaultPolicy()
	valid.GroupOverrides = map[string]string{
		GroupWildcard: ActionObserve,
		"contacts":    ActionEnforce,
	}
	valid.RuleOverrides = map[string]string{
		"email": ActionDisabled,
	}
	valid.GroupMasks = map[string]string{
		GroupWildcard: MaskAlias,
		"contacts":    MaskRedact,
	}
	valid.RuleMasks = map[string]string{
		"email": MaskToken,
	}
	valid.RuleSets = []ruleset.Subscription{
		{ID: "acme", Type: ruleset.SourceRemote, URL: "https://rules.example.com/acme.yaml", TokenEnv: "LLM_GUARD_RULES_TOKEN", UpdateInterval: 6 * time.Hour, Enabled: true},
	}
	if err := Validate(valid); err != nil {
		t.Fatalf("valid flat overrides rejected: %v", err)
	}

	invalid := map[string]func(*RuntimePolicy){
		"schema_version 1": func(p *RuntimePolicy) { p.SchemaVersion = 1 },
		"schema_version 0": func(p *RuntimePolicy) { p.SchemaVersion = 0 },
		"invalid group action": func(p *RuntimePolicy) {
			p.GroupOverrides = map[string]string{"contacts": "block"}
		},
		"invalid wildcard action": func(p *RuntimePolicy) {
			p.GroupOverrides = map[string]string{GroupWildcard: "yolo"}
		},
		"invalid rule action": func(p *RuntimePolicy) {
			p.RuleOverrides = map[string]string{"email": "off"}
		},
		"wildcard in rule_overrides": func(p *RuntimePolicy) {
			p.RuleOverrides = map[string]string{GroupWildcard: ActionObserve}
		},
		"wildcard in rule_masks": func(p *RuntimePolicy) {
			p.RuleMasks = map[string]string{GroupWildcard: MaskToken}
		},
		"bad group override key": func(p *RuntimePolicy) {
			p.GroupOverrides = map[string]string{"a b": ActionObserve}
		},
		"bad group mask key": func(p *RuntimePolicy) {
			p.GroupMasks = map[string]string{"a b": MaskAlias}
		},
		"bad rule mask mode": func(p *RuntimePolicy) {
			p.RuleMasks = map[string]string{"email": "fancy"}
		},
		"bad security": func(p *RuntimePolicy) {
			p.Security.ProviderCredentials = "maybe"
		},
		"empty telemetry": func(p *RuntimePolicy) {
			p.Security.Telemetry = ""
		},
		"bad telemetry": func(p *RuntimePolicy) {
			p.Security.Telemetry = "sinkhole"
		},
		"exception both": func(p *RuntimePolicy) {
			p.Exceptions = []PolicyException{{ID: "x", Value: "a", Pattern: "b"}}
		},
		"exception regex": func(p *RuntimePolicy) {
			p.Exceptions = []PolicyException{{ID: "x", Pattern: "("}}
		},
		"exception type": func(p *RuntimePolicy) {
			p.Exceptions = []PolicyException{{ID: "x", Value: "a", Types: []string{"unicorn"}}}
		},
		"duplicate exception": func(p *RuntimePolicy) {
			p.Exceptions = []PolicyException{{ID: "x", Value: "a"}, {ID: "x", Value: "b"}}
		},
		"custom rule": func(p *RuntimePolicy) {
			p.CustomRules = []CustomRule{{ID: "x", Category: "SECRETS", Action: ActionEnforce, Recipe: RuleRecipe{Kind: KindCustomRegex, CustomRegex: &CustomRegexRecipe{Pattern: "("}}}}
		},
		"duplicate ruleset": func(p *RuntimePolicy) {
			sub := ruleset.Subscription{ID: "acme", Type: ruleset.SourceRemote, URL: "https://rules.example.com/acme.yaml", Enabled: true}
			p.RuleSets = []ruleset.Subscription{sub, sub}
		},
	}
	for name, mutate := range invalid {
		p := DefaultPolicy()
		mutate(&p)
		if err := Validate(p); !errors.Is(err, ErrInvalidPolicy) {
			t.Errorf("%s: got %v, want ErrInvalidPolicy", name, err)
		}
	}
}

func TestExportImportYAMLv2AndRejectsV1(t *testing.T) {
	s, _, _ := openStore(t)
	st, err := s.Update(ctx, 1, func(p *RuntimePolicy) error {
		p.Security.Telemetry = TelemetryDrop
		p.GroupOverrides = map[string]string{GroupWildcard: ActionObserve, "contacts": ActionEnforce}
		p.RuleOverrides = map[string]string{"email": ActionDisabled}
		p.GroupMasks = map[string]string{GroupWildcard: MaskAlias}
		p.RuleMasks = map[string]string{"phone": MaskRedact}
		p.Exceptions = []PolicyException{{ID: "fixture", Value: "acme_test", Types: []string{"secret"}, Enabled: true}}
		p.RuleSets = []ruleset.Subscription{{ID: "acme", Type: ruleset.SourceLocal, Path: "/etc/llm-guard/acme.yaml", UpdateInterval: time.Hour, Enabled: true}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	data, err := s.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, "schema_version: 2\n") || !strings.Contains(text, "format: llm-guard-policy\n") {
		t.Fatalf("unexpected export YAML:\n%s", text)
	}
	if !strings.Contains(text, "policy:\n  schema_version: 2\n  security:\n    ") {
		t.Fatalf("expected 2-space indented YAML:\n%s", text)
	}
	var exported ExportDocument
	dec := yaml.NewDecoder(strings.NewReader(text))
	dec.KnownFields(true)
	if err := dec.Decode(&exported); err != nil {
		t.Fatalf("export is not valid YAML ExportDocument: %v\n%s", err, text)
	}
	if exported.SchemaVersion != 2 || exported.Version != st.Version || exported.Format != ExportFormat {
		t.Fatalf("exported envelope = %+v", exported)
	}

	other, _, _ := openStore(t)
	imported, err := other.Import(ctx, 1, data)
	if err != nil {
		t.Fatal(err)
	}
	if imported.Version != 2 || !reflect.DeepEqual(imported.Policy, st.Policy) {
		t.Fatalf("imported = %+v, want policy %+v", imported, st.Policy)
	}
	if _, err := other.Import(ctx, 1, data); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale import: got %v, want ErrConflict", err)
	}

	// Bare v2 YAML document without ExportDocument envelope.
	bareYAML := `
schema_version: 2
security:
  provider_credentials: block
  on_unsupported: pass
  file_operations: allow
  telemetry: block
group_overrides:
  "*": observe
  contacts: enforce
rule_overrides:
  email: disabled
group_masks:
  "*": alias
rule_masks:
  phone: redact
rulesets:
  - id: acme
    type: local
    path: /x.yaml
    update_interval: 1h
    enabled: true
`
	imported, err = other.Import(ctx, imported.Version, []byte(bareYAML))
	if err != nil {
		t.Fatalf("bare v2 YAML import: %v", err)
	}
	if imported.Policy.GroupOverrides["*"] != ActionObserve ||
		imported.Policy.GroupOverrides["contacts"] != ActionEnforce ||
		imported.Policy.RuleOverrides["email"] != ActionDisabled ||
		imported.Policy.GroupMasks["*"] != MaskAlias ||
		imported.Policy.RuleMasks["phone"] != MaskRedact ||
		imported.Policy.Security.Telemetry != TelemetryBlock {
		t.Fatalf("bare yaml imported = %+v", imported.Policy)
	}

	// Bare v2 JSON document also decodes cleanly.
	bareJSON := `{"schema_version":2,"security":{"provider_credentials":"allow","on_unsupported":"block","file_operations":"block","telemetry":"mask"},"group_overrides":{"*":"enforce"}}`
	if p, err := DecodeImport([]byte(bareJSON)); err != nil || p.GroupOverrides["*"] != ActionEnforce {
		t.Fatalf("bare json import: p=%+v err=%v", p, err)
	}

	rejects := map[string]string{
		"v1 envelope yaml":  "format: llm-guard-policy\nschema_version: 1\nexported_at: 2026-12-03T00:00:00Z\npolicy:\n  schema_version: 1\n  security:\n    provider_credentials: allow\n    on_unsupported: block\n    file_operations: block\n    telemetry: mask\n",
		"v1 bare yaml":      "schema_version: 1\nsecurity: {provider_credentials: allow, on_unsupported: block, file_operations: block, telemetry: mask}\n",
		"v1 envelope json":  `{"format":"llm-guard-policy","schema_version":1,"policy":{"schema_version":1,"security":{"provider_credentials":"allow","on_unsupported":"block","file_operations":"block","telemetry":"mask"}}}`,
		"v1 inner policy":   "format: llm-guard-policy\nschema_version: 2\nexported_at: 2026-12-03T00:00:00Z\npolicy:\n  schema_version: 1\n  security:\n    provider_credentials: allow\n    on_unsupported: block\n    file_operations: block\n    telemetry: mask\n",
		"unknown profiles":  "schema_version: 2\nsecurity: {provider_credentials: allow, on_unsupported: block, file_operations: block, telemetry: mask}\nprofiles: []\n",
		"unknown routes":    "schema_version: 2\nsecurity: {provider_credentials: allow, on_unsupported: block, file_operations: block, telemetry: mask}\nroutes: []\n",
		"unknown active":    "schema_version: 2\nsecurity: {provider_credentials: allow, on_unsupported: block, file_operations: block, telemetry: mask}\nactive_profile_id: strict\n",
		"unknown v1 env":    "format: llm-guard-policy\nschema_version: 2\nrevision: 1\ndigest: abc\nexported_at: 2026-12-03T00:00:00Z\npolicy:\n  schema_version: 2\n  security:\n    provider_credentials: allow\n    on_unsupported: block\n    file_operations: block\n    telemetry: mask\n",
		"unknown json key":  `{"schema_version":2,"security":{"provider_credentials":"allow","on_unsupported":"block","file_operations":"block","telemetry":"mask"},"surprise":1}`,
		"missing telemetry": "schema_version: 2\nsecurity: {provider_credentials: allow, on_unsupported: block, file_operations: block}\n",
		"wrong format":      `{"format":"other","schema_version":2,"policy":{"schema_version":2,"security":{"provider_credentials":"allow","on_unsupported":"block","file_operations":"block","telemetry":"mask"}}}`,
		"empty":             "  ",
		"trailing json":     `{"schema_version":2,"security":{"provider_credentials":"allow","on_unsupported":"block","file_operations":"block","telemetry":"mask"}} {}`,
		"trailing yaml":     "schema_version: 2\nsecurity: {provider_credentials: allow, on_unsupported: block, file_operations: block, telemetry: mask}\n---\nextra: 1\n",
	}
	for name, doc := range rejects {
		if _, err := other.Import(ctx, imported.Version, []byte(doc)); !errors.Is(err, ErrInvalidPolicy) {
			t.Errorf("%s: got %v, want ErrInvalidPolicy", name, err)
		}
	}
}

func TestWithSeedPolicy(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "policy.db")
	seed := DefaultPolicy()
	seed.GroupOverrides = map[string]string{GroupWildcard: ActionObserve}
	s, err := Open(path, WithSeedPolicy(seed))
	if err != nil {
		t.Fatal(err)
	}
	head, err := s.Current(ctx)
	if err != nil || head.Version != 1 || head.Policy.GroupOverrides[GroupWildcard] != ActionObserve {
		t.Fatalf("head = %+v, %v", head, err)
	}
	s.Close()

	other := DefaultPolicy()
	s, err = Open(path, WithSeedPolicy(other))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if head, err := s.Current(ctx); err != nil || head.Policy.GroupOverrides[GroupWildcard] != ActionObserve {
		t.Fatalf("seed replaced an existing database: %+v, %v", head, err)
	}

	bad := DefaultPolicy()
	bad.RuleOverrides = map[string]string{GroupWildcard: ActionObserve}
	if _, err := Open(filepath.Join(dir, "bad.db"), WithSeedPolicy(bad)); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("invalid seed accepted: %v", err)
	}
}
