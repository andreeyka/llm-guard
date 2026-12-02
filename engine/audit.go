package engine

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/detect"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// AuditOptions selects what AuditCatalog examines.
type AuditOptions struct {
	// IncludeDisabled audits disabled rules as if enforced, to find the
	// conflicts they would bring when switched on.
	IncludeDisabled bool `json:"include_disabled,omitempty"`
	// ExtraProbes are texts audited with the built-in probe corpus.
	ExtraProbes []string `json:"extra_probes,omitempty"`
	// RunCostBench measures what each rule costs on a synthetic mixed text.
	RunCostBench bool `json:"run_cost_bench,omitempty"`
}

// AuditReport describes how the rules of a policy interact. Samples come
// from rule examples, the built-in probe corpus and AuditOptions.ExtraProbes,
// never from traffic.
type AuditReport struct {
	TotalRules    int `json:"total_rules"`
	EnforceRules  int `json:"enforce_rules"`
	ObserveRules  int `json:"observe_rules"`
	DisabledRules int `json:"disabled_rules"`
	// Audited counts the rules compiled for the audit; Probes the texts run.
	Audited int `json:"audited"`
	Probes  int `json:"probes"`

	DeadRules []AuditDeadRule `json:"dead_rules"`
	// Shadowed are values a rule loses to a rule that is not simply its
	// higher-tier fallback: they are warnings.
	Shadowed []AuditShadowed `json:"shadowed"`
	// Fallbacks are values a rule loses, as designed, to a rule of the same
	// category and a higher tier, such as a generic key rule to a vendor
	// rule. They are expected and never warnings.
	Fallbacks       []AuditShadowed        `json:"fallbacks"`
	Conflicts       []AuditConflict        `json:"conflicts"`
	ExampleFailures []AuditExampleFailure  `json:"example_failures"`
	MissingMetadata []AuditMissingMetadata `json:"missing_metadata"`
	Costs           []AuditRuleCost        `json:"costs,omitempty"`
	Summary         AuditSummary           `json:"summary"`
}

// AuditDeadRule is a rule that never takes effect in the full catalog.
type AuditDeadRule struct {
	RuleID string `json:"rule_id"`
	Reason string `json:"reason"`
	// ShadowedBy lists the rules that won where this rule matched.
	ShadowedBy []string `json:"shadowed_by,omitempty"`
}

// AuditShadowed counts values a rule finds on its own but loses to another
// rule in the full catalog.
type AuditShadowed struct {
	RuleID       string `json:"rule_id"`
	ShadowedBy   string `json:"shadowed_by"`
	Sample       string `json:"sample"`
	Count        int    `json:"count"`
	SameType     bool   `json:"same_type"`
	SameCategory bool   `json:"same_category"`
	// Observe marks a shadowed rule in observe mode: live traffic reports
	// its finding as covered by the winner (Finding.CoveredBy).
	Observe bool `json:"observe,omitempty"`
}

// Kinds of AuditConflict.
const (
	ConflictTypeMismatch     = "type_mismatch"
	ConflictCategoryMismatch = "category_mismatch"
	ConflictPartialOverlap   = "partial_overlap"
	ConflictDuplicatePattern = "duplicate_pattern"
)

// AuditConflict is a pair of rules whose matches overlap on their own, before
// resolution, or that share a pattern.
type AuditConflict struct {
	Kind   string   `json:"kind"`
	Rules  []string `json:"rules"`
	Sample string   `json:"sample,omitempty"`
	Detail string   `json:"detail,omitempty"`
	Count  int      `json:"count"`
	// Critical conflicts fail a strict audit.
	Critical bool `json:"critical,omitempty"`
}

// AuditExampleFailure is a rule example that does not hold in the full
// catalog: a match example the rule does not win, or a skip example it finds.
type AuditExampleFailure struct {
	RuleID    string   `json:"rule_id"`
	Example   string   `json:"example"`
	WantMatch bool     `json:"want_match"`
	GotRules  []string `json:"got_rules"`
}

// AuditMissingMetadata lists the descriptive fields a rule lacks.
type AuditMissingMetadata struct {
	RuleID  string   `json:"rule_id"`
	Missing []string `json:"missing"`
}

// AuditRuleCost is what one rule costs on its own over the synthetic corpus.
type AuditRuleCost struct {
	RuleID     string  `json:"rule_id"`
	NS         int64   `json:"ns"`
	NSPerKiB   float64 `json:"ns_per_kib"`
	Candidates int     `json:"candidates"`
}

// AuditSummary counts the problems of a report. Critical problems are dead
// rules, failing examples and critical conflicts; shadowing, other conflicts
// and missing metadata are warnings. Expected fallbacks are counted apart.
type AuditSummary struct {
	CriticalCount int `json:"critical_count"`
	WarningCount  int `json:"warning_count"`
	FallbackCount int `json:"fallback_count"`
}

// Summarize recounts the summary from the lists of the report. AuditCatalog
// calls it; a caller that filters the lists calls it again.
func (r *AuditReport) Summarize() {
	r.Summary = AuditSummary{
		CriticalCount: len(r.DeadRules) + len(r.ExampleFailures),
		WarningCount:  len(r.Shadowed) + len(r.MissingMetadata),
		FallbackCount: len(r.Fallbacks),
	}
	for _, conflict := range r.Conflicts {
		if conflict.Critical {
			r.Summary.CriticalCount++
		} else {
			r.Summary.WarningCount++
		}
	}
}

// HasCritical reports whether the audit found a critical problem.
func (r AuditReport) HasCritical() bool { return r.Summary.CriticalCount > 0 }

// auditProbes is a curated corpus over the domains the built-in rules cover,
// with ordinary text that must stay public. Every value is synthetic.
var auditProbes = []string{
	// Email and shell prompts.
	"Contact ivan.petrov@example-corp.ru for access",
	"mail john.smith@gmail.com today",
	"root@db-prod-01:~# systemctl restart nginx",
	"deploy@10.0.12.7:/srv/app$ ls",
	"ssh admin@build-01.corp.internal",
	// Phones.
	"Тел.: +7 (912) 345-67-89", "звоните 8 912 345 67 89", "call +1 (415) 555-0132", "(415) 555-0132",
	"móvil +34 612 345 678", "+442071838750",
	// Names.
	"Клиент Иванов Иван Иванович обратился", "Петров П. П. подписал", "Dear John Smith,", "Меня зовут Анна",
	// Addresses and cities.
	"адрес: г. Москва, ул. Лесная, д. 8, кв. 12", "город: Ладожск", "Я из Москвы, живу в Ереване.",
	// Identifiers.
	"СНИЛС 112-233-445 95", "ИНН 7707083893", "паспорт 4510 123456", "SSN 123-45-6789", "DNI 12345678Z",
	"IBAN DE89370400440532013000", "card 4111 1111 1111 1111 exp 12/29 cvv 123", "ОГРН 1027700132195",
	// Networks.
	"server 192.168.10.24 is down", "allow 10.0.0.0/8", "ipv6 2001:db8::ff00:42:8329", "connect 203.0.113.7:8443",
	"db-prod-01.corp.example.com:5432",
	// Coordinates and time zones.
	"GPS 55.7558, 37.6173", "55°45′21″N 37°37′03″E", "geo:55.75,37.61", "zone Europe/Moscow; UTC+4",
	// Vendor keys and tokens.
	"aws_access_key_id = AKIAIOSFODNN7EXAMPLE",
	"aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	"ANTHROPIC_API_KEY=sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEf-ABCDEFAA",
	"OPENAI_API_KEY=sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGh",
	"token: ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
	"slack xoxb-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx",
	"key=AIzaSyA1b2C3d4E5f6G7h8I9j0KlMnOpQrStUvW",
	"Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
	"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1c7+9z5Pad7OejecsQ0bu3aumpgbcp7ZyR9vq0uFzLAyFH3l\nZ0Zy0mJ8pWB3rJ4NmE8kX2Wq1T7k3V9a2pQ4sL6c8D0yN5fH7jR1tG3uB9wV2xM4\n-----END RSA PRIVATE KEY-----",
	`{"type": "service_account", "project_id": "demo-project", "private_key_id": "0123456789abcdef0123456789abcdef01234567", "private_key": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\n-----END PRIVATE KEY-----\n", "client_email": "svc@demo-project.iam.gserviceaccount.com"}`,
	// URIs and connection strings.
	"postgres://admin:S3cr3tP4ss99@db.internal:5432/app",
	"host=db.internal port=5432 user=alice password=S3cr3tP4ss99 dbname=orders",
	"dsn: app:S3cr3tP4ss99@tcp(10.0.0.5:3306)/orders?parseTime=true",
	"mongodb+srv://svc:S3cr3tP4ss99@cluster0.example.net/db",
	"https://api.example.com/v1/items?token=Q8zX4mN2pL7vR1tK9wB3cY6hJ5",
	// Password assignments.
	`password = "S3cr3tP4ss99"`, "DB_PASSWORD=hunter2hunter2", "export API_KEY=0123456789abcdef0123456789abcdef",
	// Ordinary code and logs.
	"port=8080", "host=localhost", "user=alice", "func main() { fmt.Println(\"hello\") }",
	"2026-11-28T17:38:33Z INFO server started on :8080", "if user.name == obj.id { return nil }",
	"losses: 0.45, 0.32 then scale(1.05, 1.05)",
}

// auditRule is one rule compiled on its own for the audit.
type auditRule struct {
	rule    catalog.Rule
	observe bool
	solo    *detect.Engine
}

// auditStats accumulates the comparison of solo and full results.
type auditStats struct {
	found, won map[string]int
	shadowedBy map[string]map[string]bool
	shadowed   map[[2]string]*AuditShadowed
	conflicts  map[string]*AuditConflict
	order      []string // conflict keys in first-seen order
	shadowKeys [][2]string
	fallback   map[[2]string]*AuditShadowed
	fallKeys   [][2]string
	observe    map[string]bool
	rules      map[string]catalog.Rule
}

// expectedFallback reports whether a rule losing to winner is the designed
// precedence of tiers: the same category, and a winner of a higher tier.
func (st *auditStats) expectedFallback(loser, winner string) bool {
	l, w := st.rules[loser], st.rules[winner]
	return l.Category == w.Category && w.EffectiveTier().Rank() > l.EffectiveTier().Rank()
}

// fullPass is what the full catalog finds in one text: the enforced
// findings and, apart, those of the observe rules.
type fullPass struct{ enforced, observed []domain.Finding }

func (p fullPass) of(observe bool) []domain.Finding {
	if observe {
		return p.observed
	}
	return p.enforced
}

func runFull(ctx context.Context, full *detect.Engine, text string, selector *catalog.FieldSelector) (fullPass, error) {
	res, err := full.DetectSample(ctx, text, selector)
	if err != nil {
		return fullPass{}, err
	}
	pass := fullPass{enforced: res.Findings}
	if observer := full.Observer(); observer != nil {
		res, err = observer.DetectSample(ctx, text, selector)
		if err != nil {
			return fullPass{}, err
		}
		pass.observed = res.Findings
	}
	return pass, nil
}

// AuditCatalog examines the rules of a compiled policy: every rule runs on
// its own and with the full catalog over its examples and a probe corpus,
// and the report lists dead rules, shadowing, conflicting overlaps, failing
// examples, missing metadata and, optionally, rule costs.
func AuditCatalog(ctx context.Context, pol *Policy, opts AuditOptions) (AuditReport, error) {
	if ctx == nil || !pol.usable() {
		return AuditReport{}, invalid("an audit needs a compiled policy")
	}
	c := pol.set.Catalog
	var report AuditReport
	var active []catalog.Rule
	var rules []auditRule
	for _, r := range c.Rules {
		report.TotalRules++
		switch r.Action {
		case domain.Enforce:
			report.EnforceRules++
		case domain.Observe:
			report.ObserveRules++
		case domain.Disabled:
			report.DisabledRules++
			if !opts.IncludeDisabled {
				continue
			}
		}
		solo := r
		solo.Action, solo.Examples = domain.Enforce, nil
		engine, err := detect.New(catalog.Catalog{Rules: []catalog.Rule{solo}, Exceptions: c.Exceptions})
		if err != nil {
			report.DeadRules = append(report.DeadRules, AuditDeadRule{RuleID: string(r.ID), Reason: "does not compile: " + err.Error()})
			continue
		}
		// The full catalog runs as traffic does: observe rules in their own
		// pass, disabled rules enforced when included.
		solo.Action = r.Action
		if r.Action == domain.Disabled {
			solo.Action = domain.Enforce
		}
		active = append(active, solo)
		rules = append(rules, auditRule{rule: r, observe: r.Action == domain.Observe, solo: engine})
	}
	report.Audited = len(rules)
	full, err := detect.New(catalog.Catalog{Rules: active, Exceptions: c.Exceptions})
	if err != nil {
		return AuditReport{}, &Fault{Code: CodeInvalidPolicy, Stage: StageEvaluate, Diagnostics: diagnostics(err)}
	}
	st := &auditStats{found: map[string]int{}, won: map[string]int{}, shadowedBy: map[string]map[string]bool{},
		shadowed: map[[2]string]*AuditShadowed{}, fallback: map[[2]string]*AuditShadowed{}, conflicts: map[string]*AuditConflict{},
		observe: map[string]bool{}, rules: map[string]catalog.Rule{}}
	for _, r := range rules {
		st.observe[string(r.rule.ID)] = r.observe
		st.rules[string(r.rule.ID)] = r.rule
	}

	// Each rule's own examples, read the way the rule reads them.
	for _, r := range rules {
		if r.rule.Examples == nil {
			continue
		}
		for _, list := range []struct {
			texts []string
			want  bool
		}{{r.rule.Examples.Match, true}, {r.rule.Examples.Skip, false}} {
			for _, text := range list.texts {
				if err := ctx.Err(); err != nil {
					return AuditReport{}, contextFault(StageEvaluate, err)
				}
				pass, err := runFull(ctx, full, text, r.rule.Field)
				if err != nil {
					continue
				}
				soloRes, err := r.solo.DetectSample(ctx, text, r.rule.Field)
				if err != nil {
					continue
				}
				id := string(r.rule.ID)
				soloFound := len(soloRes.Findings) > 0
				fullWins := slices.ContainsFunc(pass.of(r.observe), func(f domain.Finding) bool { return string(f.RuleID) == id })
				if list.want && (!soloFound || !fullWins) || !list.want && (soloFound || fullWins) {
					report.ExampleFailures = append(report.ExampleFailures, AuditExampleFailure{
						RuleID: id, Example: text, WantMatch: list.want, GotRules: ruleIDs(append(slices.Clone(pass.enforced), pass.observed...))})
				}
				if list.want {
					st.compare(text, map[string][]domain.Finding{id: soloRes.Findings}, pass)
				}
			}
		}
	}

	// The corpus: the probes and the examples of every text rule, each run
	// by every rule on its own and by the full catalog.
	corpus := append(slices.Clone(auditProbes), opts.ExtraProbes...)
	for _, r := range rules {
		if r.rule.Examples != nil && r.rule.Field == nil {
			corpus = append(corpus, r.rule.Examples.Match...)
			corpus = append(corpus, r.rule.Examples.Skip...)
		}
	}
	slices.Sort(corpus)
	corpus = slices.Compact(corpus)
	if len(corpus) > 0 && corpus[0] == "" {
		corpus = corpus[1:]
	}
	report.Probes = len(corpus)
	for _, text := range corpus {
		pass, err := runFull(ctx, full, text, nil)
		if err != nil {
			if ctx.Err() != nil {
				return AuditReport{}, contextFault(StageEvaluate, ctx.Err())
			}
			continue
		}
		solo := map[string][]domain.Finding{}
		for _, r := range rules {
			res, err := r.solo.DetectSample(ctx, text, nil)
			if err == nil && len(res.Findings) > 0 {
				solo[string(r.rule.ID)] = res.Findings
			}
		}
		st.compare(text, solo, pass)
		st.overlaps(text, solo)
	}

	st.duplicates(rules)
	report.Conflicts = make([]AuditConflict, 0, len(st.order))
	for _, k := range st.order {
		report.Conflicts = append(report.Conflicts, *st.conflicts[k])
	}
	report.Shadowed = shadowList(st.shadowKeys, st.shadowed)
	report.Fallbacks = shadowList(st.fallKeys, st.fallback)

	// Dead rules: no match example survives, or every value found is lost.
	failedMatch := map[string]int{}
	for _, f := range report.ExampleFailures {
		if f.WantMatch {
			failedMatch[f.RuleID]++
		}
	}
	for _, r := range rules {
		id := string(r.rule.ID)
		by := slices.Sorted(maps.Keys(st.shadowedBy[id]))
		switch {
		case r.rule.Examples != nil && len(r.rule.Examples.Match) > 0 && failedMatch[id] == len(r.rule.Examples.Match):
			report.DeadRules = append(report.DeadRules, AuditDeadRule{RuleID: id, Reason: "wins none of its own match examples", ShadowedBy: by})
		case st.found[id] > 0 && st.won[id] == 0 && len(by) > 0:
			report.DeadRules = append(report.DeadRules, AuditDeadRule{RuleID: id, Reason: "every value it finds is shadowed", ShadowedBy: by})
		}
	}

	for _, r := range c.Rules {
		var missing []string
		if r.Examples == nil || len(r.Examples.Match) == 0 {
			missing = append(missing, "examples")
		}
		if r.Group == "" {
			missing = append(missing, "group")
		}
		if r.Title == "" {
			missing = append(missing, "title")
		}
		if len(missing) > 0 {
			report.MissingMetadata = append(report.MissingMetadata, AuditMissingMetadata{RuleID: string(r.ID), Missing: missing})
		}
	}

	if opts.RunCostBench {
		if report.Costs, err = auditCosts(ctx, rules, corpus); err != nil {
			return AuditReport{}, err
		}
	}

	report.Summarize()
	if report.DeadRules == nil {
		report.DeadRules = []AuditDeadRule{}
	}
	if report.ExampleFailures == nil {
		report.ExampleFailures = []AuditExampleFailure{}
	}
	if report.MissingMetadata == nil {
		report.MissingMetadata = []AuditMissingMetadata{}
	}
	return report, nil
}

// compare records, for each value a rule finds on its own, whether the rule
// keeps it in the full catalog or which rule takes it. A value an observe
// rule keeps in its own pass but an enforced rule also covers is reported
// as covered (live findings name the enforced rule in CoveredBy).
func (st *auditStats) compare(text string, solo map[string][]domain.Finding, pass fullPass) {
	for _, id := range slices.Sorted(maps.Keys(solo)) {
		observe := st.observe[id]
		for _, f := range solo[id] {
			st.found[id]++
			kept, winner := resolvedBy(id, f.Span, pass.of(observe))
			if kept && observe {
				if _, cover := resolvedBy(id, f.Span, pass.enforced); cover != nil {
					kept, winner = false, cover
				}
			}
			switch {
			case kept:
				st.won[id]++
			case winner != nil:
				st.shadow(id, f, *winner, text, observe)
			}
		}
	}
}

// resolvedBy reports whether a final finding of the rule overlaps span, or
// else the first final finding of another rule that does.
func resolvedBy(id string, span domain.Span, final []domain.Finding) (bool, *domain.Finding) {
	var winner *domain.Finding
	for i := range final {
		g := &final[i]
		if !overlap(span, g.Span) {
			continue
		}
		if string(g.RuleID) == id {
			return true, nil
		}
		if winner == nil {
			winner = g
		}
	}
	return false, winner
}

// shadow records a value a rule lost. A loss to a higher-tier fallback is
// expected and kept apart; only other losses can make a rule dead.
func (st *auditStats) shadow(id string, f, winner domain.Finding, text string, observe bool) {
	by := string(winner.RuleID)
	list, keys := st.shadowed, &st.shadowKeys
	if st.expectedFallback(id, by) {
		list, keys = st.fallback, &st.fallKeys
	} else {
		if st.shadowedBy[id] == nil {
			st.shadowedBy[id] = map[string]bool{}
		}
		st.shadowedBy[id][by] = true
	}
	key := [2]string{id, by}
	if s := list[key]; s != nil {
		s.Count++
		return
	}
	*keys = append(*keys, key)
	list[key] = &AuditShadowed{RuleID: id, ShadowedBy: by, Sample: sample(text), Count: 1,
		SameType: f.Type == winner.Type, SameCategory: f.Category == winner.Category, Observe: observe}
}

// shadowList orders recorded losses by count, then by rule.
func shadowList(keys [][2]string, recorded map[[2]string]*AuditShadowed) []AuditShadowed {
	out := make([]AuditShadowed, 0, len(keys))
	for _, k := range keys {
		out = append(out, *recorded[k])
	}
	slices.SortStableFunc(out, func(a, b AuditShadowed) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.ShadowedBy, b.ShadowedBy))
	})
	return out
}

// overlaps records raw conflicts between the solo findings of two rules.
func (st *auditStats) overlaps(text string, solo map[string][]domain.Finding) {
	ids := slices.Sorted(maps.Keys(solo))
	for i, a := range ids {
		for _, b := range ids[i+1:] {
			kinds := map[string]string{}
			for _, x := range solo[a] {
				for _, y := range solo[b] {
					if !overlap(x.Span, y.Span) {
						continue
					}
					switch {
					case x.Category != y.Category:
						kinds[ConflictCategoryMismatch] = string(x.Category) + " vs " + string(y.Category)
					case x.Type != y.Type:
						kinds[ConflictTypeMismatch] = string(x.Type) + " vs " + string(y.Type)
					}
					if crosses(x.Span, y.Span) {
						kinds[ConflictPartialOverlap] = "the spans cross: resolution keeps one and drops the other whole"
					}
				}
			}
			for _, kind := range slices.Sorted(maps.Keys(kinds)) {
				st.conflict(kind, []string{a, b}, text, kinds[kind], false)
			}
		}
	}
}

// duplicates records rules with the same pattern and flags reading the same
// place. Rules that also share every detection setting are critical; rules
// that differ in checks, keywords or layout only overlap.
func (st *auditStats) duplicates(rules []auditRule) {
	byPattern := map[string][]auditRule{}
	var keys []string
	for _, r := range rules {
		where, _ := json.Marshal([]any{r.rule.Field, r.rule.Scope, r.rule.Context})
		key := strings.Join(slices.Sorted(slices.Values(flagNames(r.rule.Flags))), ",") + "\x00" + string(where) + "\x00" + r.rule.Pattern + "\x00" + r.rule.Lexicon
		if byPattern[key] == nil {
			keys = append(keys, key)
		}
		byPattern[key] = append(byPattern[key], r)
	}
	for _, key := range keys {
		group := byPattern[key]
		if len(group) < 2 {
			continue
		}
		ids := make([]string, len(group))
		identical := true
		for i, r := range group {
			ids[i] = string(r.rule.ID)
			identical = identical && detection(r.rule) == detection(group[0].rule)
		}
		slices.Sort(ids)
		if identical {
			st.conflict(ConflictDuplicatePattern, ids, "", "the rules detect exactly the same values", true)
		} else {
			st.conflict(ConflictDuplicatePattern, ids, "", "the rules share a pattern but differ in checks, keywords or layout", false)
		}
	}
}

// detection is the part of a rule that decides what it finds and where,
// without identity, metadata, action, precedence or replacement.
func detection(r catalog.Rule) string {
	r.ID, r.Title, r.Description, r.Tags, r.Group, r.Mask = "", "", "", nil, "", nil
	r.Action, r.Tier, r.Priority, r.Merge, r.Examples = "", "", 0, "", nil
	data, _ := json.Marshal(r)
	return string(data)
}

func (st *auditStats) conflict(kind string, rules []string, text, detail string, critical bool) {
	key := kind + "\x00" + strings.Join(rules, "\x00")
	if c := st.conflicts[key]; c != nil {
		c.Count++
		return
	}
	st.order = append(st.order, key)
	c := &AuditConflict{Kind: kind, Rules: rules, Detail: detail, Count: 1, Critical: critical}
	if text != "" {
		c.Sample = sample(text)
	}
	st.conflicts[key] = c
}

// auditCosts times each rule on its own over a synthetic mixed corpus.
func auditCosts(ctx context.Context, rules []auditRule, probes []string) ([]AuditRuleCost, error) {
	var b strings.Builder
	for b.Len() < 32<<10 {
		for _, p := range probes {
			b.WriteString(p)
			b.WriteString("\nordinary words between the samples, 42 of them, keep the text realistic.\n")
		}
	}
	corpus := b.String()
	const rounds = 3
	out := make([]AuditRuleCost, 0, len(rules))
	for _, r := range rules {
		if err := ctx.Err(); err != nil {
			return nil, contextFault(StageEvaluate, err)
		}
		cost := AuditRuleCost{RuleID: string(r.rule.ID)}
		best := time.Duration(-1)
		for range rounds {
			start := time.Now()
			res, err := r.solo.Detect(ctx, corpus)
			elapsed := time.Since(start)
			if err != nil {
				break
			}
			cost.Candidates = len(res.Findings)
			if best < 0 || elapsed < best {
				best = elapsed
			}
		}
		cost.NS = int64(max(best, 0))
		cost.NSPerKiB = float64(cost.NS) / (float64(len(corpus)) / 1024)
		out = append(out, cost)
	}
	slices.SortStableFunc(out, func(a, b AuditRuleCost) int { return cmp.Compare(b.NS, a.NS) })
	return out, nil
}

func overlap(a, b domain.Span) bool { return a.Start < b.End && b.Start < a.End }

// crosses reports overlapping spans neither of which contains the other.
func crosses(a, b domain.Span) bool {
	return overlap(a, b) && !(a.Start <= b.Start && b.End <= a.End) && !(b.Start <= a.Start && a.End <= b.End)
}

func ruleIDs(findings []domain.Finding) []string {
	out := []string{}
	for _, f := range findings {
		if id := string(f.RuleID); !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

func flagNames(flags []catalog.RegexFlag) []string {
	out := make([]string, len(flags))
	for i, f := range flags {
		out[i] = string(f)
	}
	return out
}

// maxAuditSample bounds the probe text a report carries. Probes and rule
// examples are short; the report keeps them whole so a host can replay the
// exact text (a long token cut short would no longer match).
const maxAuditSample = 4096

// sample is the probe text of a report entry, cut at maxAuditSample bytes
// on a rune boundary.
func sample(text string) string {
	if len(text) <= maxAuditSample {
		return text
	}
	cut := maxAuditSample
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut]
}
