package policystore

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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

func TestOpenSeedsDefaultPolicy(t *testing.T) {
	s, path, _ := openStore(t)
	cur, err := s.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if cur.Rev != 1 || cur.Kind != KindSeed || cur.Actor != ActorSeed || cur.Policy.ActiveProfileID != "" {
		t.Fatalf("seed = %+v", cur.RevisionSummary)
	}
	ids := []string{}
	for _, p := range cur.Policy.Profiles {
		if !p.BuiltIn {
			t.Errorf("profile %s is not built-in", p.ID)
		}
		ids = append(ids, p.ID)
	}
	if strings.Join(ids, ",") != "dev-code,corporate-pii,strict,audit-only" {
		t.Fatalf("profiles = %v", ids)
	}
	dev := cur.Policy.Profiles[0]
	if dev.GroupActions["geolocation"] != ActionDisabled || dev.GroupActions["names-global"] != ActionObserve || dev.GroupActions["address-ru"] != ActionObserve || dev.GroupActions["saas-gitleaks"] != ActionDisabled {
		t.Fatalf("dev-code = %+v", dev)
	}
	strict := cur.Policy.Profiles[2]
	if strict.Security == nil || strict.Security.ProviderCredentials != Block || !strict.Security.ObserveStrict {
		t.Fatalf("strict = %+v", strict)
	}
	if cur.Policy.Profiles[3].Mode != ModeObserve {
		t.Fatal("audit-only must observe")
	}

	// Pragmas.
	var mode string
	var fk, busy int
	if err := s.db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("journal_mode = %q, %v", mode, err)
	}
	if err := s.db.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk); err != nil || fk != 1 {
		t.Fatalf("foreign_keys = %d, %v", fk, err)
	}
	if err := s.db.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&busy); err != nil || busy != 5000 {
		t.Fatalf("busy_timeout = %d, %v", busy, err)
	}

	// Reopening does not reseed.
	if _, err := s.Update(ctx, 1, "alice", "observe", func(p *RuntimePolicy) error { p.ActiveProfileID = ProfileAuditOnly; return nil }); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	cur, err = s2.Current(ctx)
	if err != nil || cur.Rev != 2 || cur.Policy.ActiveProfileID != ProfileAuditOnly {
		t.Fatalf("after reopen: %+v, %v", cur.RevisionSummary, err)
	}
}

func TestUpdateCASAndValidation(t *testing.T) {
	s, _, _ := openStore(t)
	rec, err := s.Update(ctx, 1, "alice", "enable profile", func(p *RuntimePolicy) error {
		p.ActiveProfileID = ProfileCorporatePII
		p.Routes = append(p.Routes, RoutePolicy{ID: "codex", Name: "Codex", Enabled: true, Priority: 10, Match: RouteMatch{Providers: []string{"openai"}, Models: []string{"gpt-*"}}, ProfileID: ProfileDevCode})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Rev != 2 || rec.ParentRev != 1 || rec.Actor != "alice" || rec.Reason != "enable profile" || rec.Kind != KindUpdate {
		t.Fatalf("rec = %+v", rec.RevisionSummary)
	}

	// Stale expected revision.
	_, err = s.Update(ctx, 1, "bob", "", func(p *RuntimePolicy) error { p.ActiveProfileID = ProfileAuditOnly; return nil })
	var conflict *ConflictError
	if !errors.Is(err, ErrConflict) || !errors.As(err, &conflict) || conflict.Expected != 1 || conflict.Current != 2 {
		t.Fatalf("got %v, want conflict 1 vs 2", err)
	}

	// Invalid policies are rejected and create nothing.
	invalid := map[string]func(p *RuntimePolicy){
		"profile mode":   func(p *RuntimePolicy) { p.Profiles[0].Mode = "yolo" },
		"route mode":     func(p *RuntimePolicy) { p.Routes[0].Mode = "yolo" },
		"rule mask mode": func(p *RuntimePolicy) { p.RuleMasks = map[string]MaskOverride{"email": {MaskMode: "fancy"}} },
		"group mask key": func(p *RuntimePolicy) { p.GroupMasks = map[string]MaskOverride{"a b": {MaskMode: MaskAlias}} },
		"mask restore": func(p *RuntimePolicy) {
			p.RuleMasks = map[string]MaskOverride{"email": {MaskMode: MaskAlias, RestoreMaskMode: MaskToken}}
		},
		"profile masks":  func(p *RuntimePolicy) { p.Profiles[0].GroupMasks = map[string]string{"*": "classic"} },
		"security":       func(p *RuntimePolicy) { p.Security.ProviderCredentials = "maybe" },
		"active profile":   func(p *RuntimePolicy) { p.ActiveProfileID = "ghost" },
		"duplicate profile": func(p *RuntimePolicy) {
			p.Profiles = append(p.Profiles, p.Profiles[0])
		},
		"profile action":   func(p *RuntimePolicy) { p.Profiles[0].GroupActions["x"] = "block" },
		"route profile":    func(p *RuntimePolicy) { p.Routes[0].ProfileID = "ghost" },
		"duplicate route":  func(p *RuntimePolicy) { p.Routes = append(p.Routes, p.Routes[0]) },
		"route blank host": func(p *RuntimePolicy) { p.Routes[0].Match.Hosts = []string{" "} },
		"group override": func(p *RuntimePolicy) {
			p.GroupOverrides = map[string]ActionOverride{"ru-identity": {Action: "off"}}
		},
		"restore without ttl": func(p *RuntimePolicy) {
			p.RuleOverrides = map[string]ActionOverride{"email": {Action: ActionObserve, RestoreAction: ActionEnforce}}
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
		"ruleset": func(p *RuntimePolicy) {
			p.RuleSets = []ruleset.Subscription{{ID: "acme", Type: ruleset.SourceRemote, URL: "file:///etc/passwd", Enabled: true}}
		},
	}
	for name, mutate := range invalid {
		_, err := s.Update(ctx, 2, "alice", name, func(p *RuntimePolicy) error { mutate(p); return nil })
		if !errors.Is(err, ErrInvalidPolicy) {
			t.Errorf("%s: got %v, want ErrInvalidPolicy", name, err)
		}
	}
	// fn errors abort the update.
	boom := errors.New("boom")
	if _, err := s.Update(ctx, 2, "alice", "", func(*RuntimePolicy) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
	// A no-op update creates no revision.
	same, err := s.Update(ctx, 2, "alice", "noop", func(*RuntimePolicy) error { return nil })
	if err != nil || same.Rev != 2 {
		t.Fatalf("noop: %+v, %v", same.RevisionSummary, err)
	}
	if _, total, _ := s.ListRevisions(ctx, 10, 0); total != 2 {
		t.Fatalf("revisions = %d, want 2", total)
	}
	if _, err := s.Update(ctx, 2, " ", "", func(*RuntimePolicy) error { return nil }); err == nil {
		t.Fatal("blank actor accepted")
	}
}

func TestConcurrentUpdatesExactlyOneWins(t *testing.T) {
	s, _, _ := openStore(t)
	var wins, conflicts atomic.Int64
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.Update(ctx, 1, "worker", "", func(p *RuntimePolicy) error {
				p.Exceptions = append(p.Exceptions, PolicyException{ID: "e" + string(rune('a'+i)), Value: "v", Enabled: true})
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
		}()
	}
	wg.Wait()
	if wins.Load() != 1 || conflicts.Load() != 7 {
		t.Fatalf("wins %d conflicts %d", wins.Load(), conflicts.Load())
	}
}

func TestRollbackHistoryAndDiff(t *testing.T) {
	s, _, _ := openStore(t)
	rule := CustomRule{ID: "acme_token", Category: "SECRETS", Action: ActionEnforce, Recipe: RuleRecipe{Kind: KindTokenPrefix, TokenPrefix: &TokenPrefixRecipe{Prefixes: []string{"acme_"}, Charset: CharsetAlnum}}}
	r2, err := s.Update(ctx, 1, "alice", "custom rule", func(p *RuntimePolicy) error {
		p.CustomRules = []CustomRule{rule}
		p.Exceptions = []PolicyException{{ID: "fixture", Value: "acme_test", Enabled: true}}
		p.GroupOverrides = map[string]ActionOverride{"geolocation": {Action: ActionDisabled}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	r3, err := s.Update(ctx, r2.Rev, "bob", "edit exception, switch profile", func(p *RuntimePolicy) error {
		p.ActiveProfileID = ProfileAuditOnly
		p.Exceptions[0].Note = "edited in place"
		p.Exceptions = append(p.Exceptions, PolicyException{ID: "second", Pattern: `^test-\d+$`, Enabled: true})
		delete(p.GroupOverrides, "geolocation")
		p.RuleOverrides = map[string]ActionOverride{"email": {Action: ActionObserve}}
		p.RuleSets = []ruleset.Subscription{{ID: "acme", Type: ruleset.SourceRemote, URL: "https://example.com/a.yaml", Enabled: true}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	d, err := s.DiffRevisions(ctx, r2.Rev, r3.Rev)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(d.Sections, ",") != "active_profile,rulesets,group_overrides,rule_overrides,exceptions" {
		t.Fatalf("sections = %v", d.Sections)
	}
	if d.Exceptions.Changed[0] != "fixture" || d.Exceptions.Added[0] != "second" || d.GroupOverrides.Removed[0] != "geolocation" ||
		d.RuleOverrides.Added[0] != "email" || d.RuleSets.Added[0] != "acme" || d.ActiveProfile.To != ProfileAuditOnly {
		t.Fatalf("diff = %+v", d)
	}
	if d.CustomRules != nil || d.Profiles != nil {
		t.Fatal("unchanged sections reported")
	}

	// Roll back to revision 2: a new revision with r2's policy.
	if _, err := s.Rollback(ctx, r2.Rev, r2.Rev, "carol", "stale"); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale rollback: %v", err)
	}
	if _, err := s.Rollback(ctx, r3.Rev, 99, "carol", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing target: %v", err)
	}
	r4, err := s.Rollback(ctx, r3.Rev, r2.Rev, "carol", "undo")
	if err != nil {
		t.Fatal(err)
	}
	if r4.Rev != 4 || r4.Kind != KindRollback || r4.SourceRev != r2.Rev || r4.Digest != r2.Digest || r4.Policy.ActiveProfileID != "" {
		t.Fatalf("rollback = %+v", r4.RevisionSummary)
	}
	if d, _ := s.DiffRevisions(ctx, r2.Rev, r4.Rev); len(d.Sections) != 0 {
		t.Fatalf("rollback differs from target: %v", d.Sections)
	}

	list, total, err := s.ListRevisions(ctx, 2, 1)
	if err != nil || total != 4 || len(list) != 2 || list[0].Rev != 3 || list[1].Rev != 2 {
		t.Fatalf("list = %+v, %d, %v", list, total, err)
	}
	if _, err := s.GetRevision(ctx, 42); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetRevision(42): %v", err)
	}

	// Revisions are immutable even through raw SQL.
	if _, err := s.db.ExecContext(ctx, `UPDATE policy_revisions SET actor = 'mallory' WHERE rev = 1`); err == nil || !strings.Contains(err.Error(), "immutable") {
		t.Fatalf("update of history: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM policy_revisions WHERE rev = 1`); err == nil {
		t.Fatal("delete of history succeeded")
	}
}

func TestCorruptRevisionIsDetected(t *testing.T) {
	s, path, _ := openStore(t)
	s.Close()
	db, err := sql.Open(sqlitefile.Driver, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, stmt := range []string{
		`DROP TRIGGER policy_revisions_no_update`,
		`UPDATE policy_revisions SET policy = replace(policy, '"mask"', '"observe"') WHERE rev = 1`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if _, err := s2.Current(ctx); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("got %v, want ErrCorrupt", err)
	}
}

func TestExportImport(t *testing.T) {
	s, _, _ := openStore(t)
	r2, err := s.Update(ctx, 1, "alice", "", func(p *RuntimePolicy) error {
		p.ActiveProfileID = ProfileStrict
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

	other, _, _ := openStore(t)
	rec, err := other.Import(ctx, 1, data, "restore", "from backup")
	if err != nil {
		t.Fatal(err)
	}
	if rec.Kind != KindImport || rec.Digest != r2.Digest {
		t.Fatalf("import = %+v (digest %s, want %s)", rec.RevisionSummary, rec.Digest, r2.Digest)
	}
	if _, err := other.Import(ctx, 1, data, "restore", ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale import: %v", err)
	}

	// A hand-written YAML policy (bare, without the envelope).
	yamlDoc := `
schema_version: 1
group_masks:
  "*": {mask_mode: alias}
security: {provider_credentials: block, on_unsupported: pass, file_operations: allow}
group_overrides:
  ru-identity: {action: observe, expires_at: 2026-12-03T00:00:00Z, restore_action: enforce}
rulesets:
  - {id: acme, type: local, path: /x.yaml, update_interval: 1h, enabled: true}
`
	rec, err = other.Import(ctx, rec.Rev, []byte(yamlDoc), "ops", "yaml")
	if err != nil {
		t.Fatal(err)
	}
	if rec.Policy.GroupMasks["*"].MaskMode != MaskAlias || rec.Policy.RuleSets[0].UpdateInterval != time.Hour || rec.Policy.GroupOverrides["ru-identity"].RestoreAction != ActionEnforce {
		t.Fatalf("yaml import = %+v", rec.Policy)
	}

	for name, doc := range map[string]string{
		"unknown field":      `{"schema_version":1,"security":{"provider_credentials":"allow","on_unsupported":"block","file_operations":"block"},"surprise":1}`,
		"wrong format":       `{"format":"other","schema_version":1,"policy":{}}`,
		"invalid policy":     `{"schema_version":1,"security":{"provider_credentials":"nope","on_unsupported":"block","file_operations":"block"}}`,
		"unknown yaml":       "schema_version: 1\nextra: true\n",
		"legacy global_mode": "schema_version: 1\nglobal_mode: {mode: redact}\nsecurity: {provider_credentials: allow, on_unsupported: block, file_operations: block}\n",
		"empty":              "  ",
		"trailing json":      `{"schema_version":1} {}`,
		"bad schema vers":    `{"format":"llm-guard-policy","schema_version":2,"policy":{}}`,
	} {
		if _, err := other.Import(ctx, rec.Rev, []byte(doc), "ops", name); !errors.Is(err, ErrInvalidPolicy) {
			t.Errorf("%s: got %v, want ErrInvalidPolicy", name, err)
		}
	}
}

func TestExpireDue(t *testing.T) {
	s, _, c := openStore(t)
	now := c.Now()
	soon, later := now.Add(time.Hour), now.Add(3*time.Hour)
	r2, err := s.Update(ctx, 1, "alice", "temporary audit", func(p *RuntimePolicy) error {
		p.GroupOverrides = map[string]ActionOverride{
			"geolocation": {Action: ActionDisabled, ExpiresAt: &soon},                               // removed on expiry
			"ru-identity": {Action: ActionObserve, ExpiresAt: &soon, RestoreAction: ActionEnforce},  // restored
			"secrets":     {Action: ActionObserve, ExpiresAt: &later, RestoreAction: ActionEnforce}, // not yet
			"permanent":   {Action: ActionDisabled},                                                 // never
		}
		p.RuleOverrides = map[string]ActionOverride{"email": {Action: ActionDisabled, ExpiresAt: &soon}}
		p.GroupMasks = map[string]MaskOverride{"geolocation": {MaskMode: MaskAlias, ExpiresAt: &soon, RestoreMaskMode: MaskRedact}}
		p.RuleMasks = map[string]MaskOverride{"phone": {MaskMode: MaskRedact, ExpiresAt: &soon}, "kept": {MaskMode: MaskAlias, ExpiresAt: &later}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if next := NextExpiry(r2.Policy); next == nil || !next.Equal(soon) {
		t.Fatalf("NextExpiry = %v", next)
	}

	if rec, err := s.ExpireDue(ctx, now.Add(time.Minute)); err != nil || rec != nil {
		t.Fatalf("early expiry: %v, %v", rec, err)
	}
	rec, err := s.ExpireDue(ctx, soon)
	if err != nil || rec == nil {
		t.Fatalf("expiry: %v, %v", rec, err)
	}
	if rec.Actor != ActorTTL || rec.Kind != KindTTL || rec.ParentRev != r2.Rev ||
		rec.Reason != "expired: group_overrides.geolocation, group_overrides.ru-identity, rule_overrides.email, group_masks.geolocation, rule_masks.phone" {
		t.Fatalf("ttl revision = %+v", rec.RevisionSummary)
	}
	p := rec.Policy
	if g, r := p.GroupMasks["geolocation"], p.RuleMasks; g.MaskMode != MaskRedact || g.ExpiresAt != nil || len(r) != 1 || r["kept"].MaskMode != MaskAlias {
		t.Fatalf("masks = %+v %+v", p.GroupMasks, p.RuleMasks)
	}
	if _, ok := p.GroupOverrides["geolocation"]; ok {
		t.Fatal("expired override without restore_action was kept")
	}
	if ov := p.GroupOverrides["ru-identity"]; ov.Action != ActionEnforce || ov.ExpiresAt != nil || ov.RestoreAction != "" {
		t.Fatalf("ru-identity = %+v", ov)
	}
	if ov := p.GroupOverrides["secrets"]; ov.Action != ActionObserve || ov.ExpiresAt == nil {
		t.Fatalf("secrets expired early: %+v", ov)
	}
	if p.GroupOverrides["permanent"].Action != ActionDisabled || p.RuleOverrides != nil {
		t.Fatalf("overrides = %+v / %+v", p.GroupOverrides, p.RuleOverrides)
	}
	// Idempotent.
	if again, err := s.ExpireDue(ctx, soon); err != nil || again != nil {
		t.Fatalf("second expiry: %v, %v", again, err)
	}
	// A client still holding r2 now conflicts and must refresh.
	if _, err := s.Update(ctx, r2.Rev, "alice", "", func(*RuntimePolicy) error { return nil }); !errors.Is(err, ErrConflict) {
		t.Fatalf("got %v", err)
	}
	// Rolling back to r2 restores the temporary state; the reverter expires it again.
	if _, err := s.Rollback(ctx, rec.Rev, r2.Rev, "alice", "re-open window"); err != nil {
		t.Fatal(err)
	}
	if rec, err := s.ExpireDue(ctx, later); err != nil || rec == nil || len(rec.Policy.GroupOverrides) != 3 || rec.Policy.GroupOverrides["secrets"].Action != ActionEnforce {
		t.Fatalf("expiry after rollback: %+v, %v", rec, err)
	}
}

func TestRunAutoReverter(t *testing.T) {
	s, _, c := openStore(t)
	expires := c.Now().Add(time.Minute)
	if _, err := s.Update(ctx, 1, "alice", "", func(p *RuntimePolicy) error {
		p.GroupOverrides = map[string]ActionOverride{"geolocation": {Action: ActionObserve, ExpiresAt: &expires, RestoreAction: ActionEnforce}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	c.Advance(2 * time.Minute)
	runCtx, cancel := context.WithCancel(ctx)
	reverted := make(chan RevisionRecord, 1)
	done := make(chan error, 1)
	go func() {
		done <- s.RunAutoReverter(runCtx, 5*time.Millisecond, func(r RevisionRecord) { reverted <- r }, func(err error) { t.Error(err) })
	}()
	select {
	case r := <-reverted:
		if r.Policy.GroupOverrides["geolocation"].Action != ActionEnforce || r.Actor != ActorTTL {
			t.Fatalf("reverted = %+v", r.RevisionSummary)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("auto-reverter did not revert")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("reverter returned %v", err)
	}
}

func TestValidateAcceptsDefaultAndRuleSets(t *testing.T) {
	p := DefaultPolicy()
	p.RuleSets = []ruleset.Subscription{
		{ID: "acme", Type: ruleset.SourceRemote, URL: "https://rules.example.com/acme.yaml", TokenEnv: "LLM_GUARD_RULES_TOKEN", UpdateInterval: 6 * time.Hour, Enabled: true},
	}
	p.Routes = []RoutePolicy{{ID: "all", Name: "Catch-all", Enabled: true}}
	if err := Validate(p); err != nil {
		t.Fatal(err)
	}
	p.RuleSets = append(p.RuleSets, p.RuleSets[0])
	if err := Validate(p); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("duplicate rule-set accepted: %v", err)
	}
}

func TestWithSeedPolicy(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := dir + "/policy.db"
	seed := DefaultPolicy()
	seed.ActiveProfileID = ProfileAuditOnly
	s, err := Open(path, WithSeedPolicy(seed))
	if err != nil {
		t.Fatal(err)
	}
	head, err := s.Current(context.Background())
	if err != nil || head.Rev != 1 || head.Kind != KindSeed || head.Policy.ActiveProfileID != ProfileAuditOnly {
		t.Fatalf("head = %+v, %v", head.RevisionSummary, err)
	}
	s.Close()
	other := DefaultPolicy()
	s, err = Open(path, WithSeedPolicy(other))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if head, _ := s.Current(context.Background()); head.Policy.ActiveProfileID != ProfileAuditOnly {
		t.Fatal("seed replaced an existing database")
	}
	bad := DefaultPolicy()
	bad.ActiveProfileID = "nope"
	if _, err := Open(dir+"/p.db", WithSeedPolicy(bad)); err == nil {
		t.Fatal("invalid seed accepted")
	}
}

func TestTelemetryValidationAndLegacyMigration(t *testing.T) {
	// 1. Validate accepts mask/drop/block and rejects empty or unknown values.
	for _, valid := range []string{TelemetryMask, TelemetryDrop, TelemetryBlock} {
		p := DefaultPolicy()
		p.Security.Telemetry = valid
		if err := Validate(p); err != nil {
			t.Errorf("Validate(%q) failed: %v", valid, err)
		}
	}
	for _, bad := range []string{"", "sinkhole", "allow"} {
		p := DefaultPolicy()
		p.Security.Telemetry = bad
		if err := Validate(p); !errors.Is(err, ErrInvalidPolicy) {
			t.Errorf("Validate(%q) = %v, want ErrInvalidPolicy", bad, err)
		}
	}

	// 2. Legacy policy.db row without security.telemetry (and without telemetry in strict profile)
	// loads cleanly with Telemetry normalized to "mask", passes Update/Rollback, and produces no spurious diff.
	s, _, c := openStore(t)
	legacyJSON := `{"schema_version":1,"global_mode":{"mode":"mask"},"security":{"provider_credentials":"allow","on_unsupported":"block","file_operations":"block"},"profiles":[{"id":"strict","name":"Strict","built_in":true,"mode":"mask","security":{"provider_credentials":"block","observe_strict":true,"audit_required":true,"on_unsupported":"block","file_operations":"block"}}]}`
	legacyDigest := digest([]byte(legacyJSON))
	if _, err := s.db.ExecContext(ctx, `INSERT INTO policy_revisions(rev, parent_rev, created_at, actor, reason, kind, digest, policy) VALUES (2, 1, ?, 'legacy', 'seed', 'seed', ?, ?)`, c.Now().UTC().Format(time.RFC3339Nano), legacyDigest, legacyJSON); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE policy_head SET rev=2 WHERE id=1`); err != nil {
		t.Fatal(err)
	}

	head, err := s.Current(ctx)
	if err != nil {
		t.Fatalf("Current on legacy DB: %v", err)
	}
	if head.Policy.Security.Telemetry != TelemetryMask {
		t.Fatalf("legacy head telemetry = %q, want mask", head.Policy.Security.Telemetry)
	}
	if head.Policy.Profiles[0].Security == nil || head.Policy.Profiles[0].Security.Telemetry != TelemetryMask {
		t.Fatalf("legacy strict profile telemetry = %+v, want mask", head.Policy.Profiles[0].Security)
	}

	// Update changing only active profile (leaving telemetry at "mask") must not report a spurious security diff.
	r3, err := s.Update(ctx, 2, "alice", "switch profile", func(p *RuntimePolicy) error {
		p.ActiveProfileID = "strict"
		return nil
	})
	if err != nil {
		t.Fatalf("Update after legacy load: %v", err)
	}
	diff, err := s.DiffRevisions(ctx, 2, r3.Rev)
	if err != nil {
		t.Fatal(err)
	}
	if diff.Security != nil {
		t.Fatalf("unexpected spurious security diff after legacy load: %+v", diff.Security)
	}

	// Rollback to legacy rev 2 works cleanly.
	r4, err := s.Rollback(ctx, r3.Rev, 2, "alice", "rollback")
	if err != nil || r4.Policy.Security.Telemetry != TelemetryMask {
		t.Fatalf("Rollback to legacy rev: rec=%+v err=%v", r4, err)
	}

	// 3. DecodeImport normalizes legacy JSON & YAML without telemetry field.
	for name, raw := range map[string]string{
		"json": `{"schema_version":1,"security":{"provider_credentials":"allow","on_unsupported":"block","file_operations":"block"},"profiles":[{"id":"strict","name":"Strict","built_in":true,"mode":"mask","security":{"provider_credentials":"block","observe_strict":true,"audit_required":true,"on_unsupported":"block","file_operations":"block"}}]}`,
		"yaml": "schema_version: 1\nsecurity: {provider_credentials: allow, on_unsupported: block, file_operations: block}\n",
	} {
		p, err := DecodeImport([]byte(raw))
		if err != nil || p.Security.Telemetry != TelemetryMask {
			t.Errorf("DecodeImport(%s): telemetry=%q err=%v", name, p.Security.Telemetry, err)
		}
	}
}
