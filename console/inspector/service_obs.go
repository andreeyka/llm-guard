package inspector

import (
	"context"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/rulehistory"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
)

type historyItems struct {
	items []rulehistory.Event
	next  string
}

func (s *Services) historyPage(ctx context.Context, rule string, q console.PageQuery) (historyItems, time.Time, error) {
	return s.historyFind(ctx, rulehistory.Filter{Rule: rule}, q)
}

func (s *Services) historyFind(ctx context.Context, f rulehistory.Filter, q console.PageQuery) (historyItems, time.Time, error) {
	if s.h.history == nil {
		return historyItems{}, time.Time{}, console.Fail(console.ErrNotFound, "rule history is not recorded")
	}
	limit, err := pageLimit(q, journal.MaxPage)
	if err != nil {
		return historyItems{}, time.Time{}, err
	}
	scope := "history\x00" + f.Rule + "\x00" + f.Principal + "\x00" + f.Operation
	var before int64
	if inner, err := s.uncursor(scope, q.Cursor); err != nil {
		return historyItems{}, time.Time{}, err
	} else if inner != "" {
		if before, err = strconv.ParseInt(inner, 10, 64); err != nil || before <= 0 {
			return historyItems{}, time.Time{}, console.Fail(console.ErrInvalid, "invalid cursor")
		}
	}
	page, err := s.h.history.Find(ctx, f, limit, before)
	if err != nil {
		return historyItems{}, time.Time{}, mapped(err)
	}
	since, err := s.h.history.Since(ctx)
	if err != nil {
		return historyItems{}, time.Time{}, mapped(err)
	}
	return historyItems{items: page.Items, next: s.cursor(scope, historyCursor(page.Next))}, since.UTC(), nil
}

// auditOf reads an audit record from a history event. Provider and Subject
// come only from the verified principal recorded with the change; a caller
// label (the legacy actor header or ChangeNote.Label) stays a label, whatever
// it looks like.
func auditOf(e rulehistory.Event) console.Audit {
	a := console.Audit{ID: e.AuditID, At: e.At.UTC(), Note: console.ChangeNote{Reason: e.Reason, Label: e.Actor},
		Operation: console.Operation(e.Operation), Remote: e.Remote, Outcome: "applied"}
	if e.Change == "failed" {
		a.Outcome = "failed"
	}
	if a.ID == "" {
		a.ID = "seq-" + strconv.FormatInt(e.Seq, 10)
	}
	if model, subject, ok := cutModel(e.Principal); ok {
		a.Provider, a.Subject = model, subject
	}
	return a
}

func cutModel(principal string) (console.AccessModel, string, bool) {
	for _, m := range []console.AccessModel{console.ModelL, console.ModelM, console.ModelS} {
		if subject, ok := strings.CutPrefix(principal, string(m)+":"); ok && subject != "" {
			return m, subject, true
		}
	}
	return "", "", false
}

func (s *Services) analyticsOn() error {
	if s.h.analytics.Analytics == nil {
		return console.Fail(console.ErrNotFound, "analytics are not enabled")
	}
	return nil
}

func statsOf(r journal.RuleStats) console.RuleStats {
	return console.RuleStats{Rule: r.Rule, Total: int64(r.Total), Masked: int64(r.Masked), Observed: int64(r.Observed), Covered: int64(r.Covered),
		Lost: int64(r.Lost), TopBy: r.TopBy, Restored: int64(r.Restored), Flows: int64(r.Flows), Values: int64(r.Values), TopValue: int64(r.TopValue),
		LastSeen: r.LastSeen.UTC(), FalseValues: int64(r.FalseValues), FalseHits: int64(r.FalseHits)}
}

func counts(in []journal.Count) []console.Count {
	out := make([]console.Count, 0, len(in))
	for _, c := range in {
		out = append(out, console.Count{Key: c.Key, Count: int64(c.Count)})
	}
	return out
}

// RuleAnalytics follows the journal views: paths only with originals, example
// values only with originals and bodies, and both only for reveal requests.
func (s *Services) RuleAnalytics(ctx context.Context, req console.AnalyticsRequest) (console.RuleAnalytics, error) {
	if _, err := s.authorize(ctx, req.Meta, console.OpAnalyticsRule, revealScope(req.Reveal)...); err != nil {
		return console.RuleAnalytics{}, err
	}
	if err := s.analyticsOn(); err != nil {
		return console.RuleAnalytics{}, err
	}
	top := req.Top
	if top < 0 || top > maxTopValues {
		return console.RuleAnalytics{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "top", Message: "top must be between 0 and 50"}
	}
	if top == 0 {
		top = 20
	}
	if req.Reveal {
		ctx = journal.WithOriginals(ctx)
	} else {
		ctx = journal.WithoutOriginals(ctx)
	}
	a, err := s.h.analytics.RuleAnalytics(ctx, req.Rule, top)
	if err != nil {
		return console.RuleAnalytics{}, mapped(err)
	}
	paths, examples := s.h.analytics.paths && req.Reveal, s.h.analytics.examples && req.Reveal
	out := console.RuleAnalytics{Meta: s.meta(), RuleStats: console.RuleStats{Rule: a.Rule, Total: int64(a.Total), Masked: int64(a.Masked),
		Observed: int64(a.Observed), Covered: int64(a.Covered), Lost: int64(a.Lost), Restored: int64(a.Restored), Flows: int64(a.Flows), Values: int64(a.Values),
		FalseHits: int64(a.Verdicts.FalseHits)}, Since: a.Since.UTC(), Fingerprinted: int64(a.Fingerprinted),
		Days: []console.DayCount{}, Endpoints: counts(a.Endpoints), Types: counts(a.Types), Paths: []console.Count{}, Top: []console.ValueCount{},
		PathsKept: paths, ExamplesKept: examples, LostTo: counts(a.LostTo), CoveredBy: counts(a.CoveredBy),
		Verdicts: console.VerdictCounts{FalsePositive: int64(a.Verdicts.FalsePositive), Confirmed: int64(a.Verdicts.Confirmed), FalseHits: int64(a.Verdicts.FalseHits)}}
	if paths {
		out.Paths = counts(a.Paths)
	}
	for _, d := range a.Days {
		out.Days = append(out.Days, console.DayCount{Day: d.Day, Masked: int64(d.Masked), Observed: int64(d.Observed), Restored: int64(d.Restored)})
	}
	for _, v := range a.Top {
		c := console.ValueCount{Fingerprint: v.Value, Count: int64(v.Count), Flows: int64(v.Flows), LastFlow: v.LastFlow, LastHit: v.LastHit,
			LastSeen: v.LastSeen.UTC(), Verdict: console.VerdictKind(v.Verdict)}
		if examples {
			c.Example, c.ExampleFlow, c.ExampleHit = v.Example, v.ExampleFlow, v.ExampleHit
		}
		out.Top = append(out.Top, c)
	}
	return out, nil
}

func (s *Services) Report(ctx context.Context, req console.Request) (console.AnalyticsReport, error) {
	if _, err := s.authorize(ctx, req.Meta, console.OpAnalyticsReport); err != nil {
		return console.AnalyticsReport{}, err
	}
	if err := s.analyticsOn(); err != nil {
		return console.AnalyticsReport{}, err
	}
	rows, flows, err := s.h.analytics.Report(ctx)
	if err != nil {
		return console.AnalyticsReport{}, mapped(err)
	}
	out := console.AnalyticsReport{Meta: s.meta(), Flows: int64(flows), Rules: make([]console.RuleStats, 0, len(rows))}
	for _, r := range rows {
		out.Rules = append(out.Rules, statsOf(r))
	}
	if s.h.costs != nil {
		c := s.costs()
		out.Costs = &c
	}
	return out, nil
}

func (s *Services) costs() console.Costs {
	c := s.h.costs()
	out := console.Costs{Meta: s.meta(), Since: c.Since.UTC(), SampleRate: c.SampleRate, Calls: c.Calls, ObserveCalls: c.ObserveCalls, Rules: []console.RuleCost{}}
	for _, r := range c.Rules {
		out.Rules = append(out.Rules, console.RuleCost{Rule: r.Rule, Mode: r.Mode, Scans: r.Scans, NS: r.NS, Candidates: r.Candidates})
	}
	return out
}

func (s *Services) Costs(ctx context.Context, req console.Request) (console.Costs, error) {
	if _, err := s.authorize(ctx, req.Meta, console.OpAnalyticsCosts); err != nil {
		return console.Costs{}, err
	}
	if s.h.costs == nil {
		return console.Costs{}, console.Fail(console.ErrNotFound, "rule costs are not available")
	}
	return s.costs(), nil
}

// SetVerdict marks a value fingerprint. It is a mutation: CAS on the catalog
// revision, the verified subject is logged by the transport.
func (s *Services) SetVerdict(ctx context.Context, req console.VerdictRequest) (console.ChangeResult, error) {
	_, id, err := s.mutation(ctx, req.Mutation, console.OpVerdictsSet)
	if err != nil {
		return console.ChangeResult{}, err
	}
	if err := s.analyticsOn(); err != nil {
		return console.ChangeResult{}, err
	}
	v := req.Verdict
	if len(v.Fingerprint) != 16 || len(v.FlowID) > 64 || len(v.HitID) > 16 || v.Rule == "" {
		return console.ChangeResult{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "verdict", Message: "invalid verdict"}
	}
	// The verdict is written while no catalog change can be published, so the
	// revision it was checked against is the one it applies to.
	err = s.h.control.Guard(req.ExpectedRevision, func(revision string) error {
		if err := s.h.analytics.SetVerdict(ctx, journal.Verdict{Rule: v.Rule, Value: v.Fingerprint, Verdict: string(v.Verdict), FlowID: v.FlowID, HitID: v.HitID}); err != nil {
			return &console.ServiceError{Kind: console.ErrInvalid, Field: "verdict", Message: "invalid verdict"}
		}
		id.revision = revision
		return nil
	})
	if err != nil {
		return console.ChangeResult{}, mapped(err)
	}
	return s.changed(id), nil
}

func (s *Services) MarkedValues(ctx context.Context, req console.RulePageRequest) (console.Page[console.Verdict], error) {
	if _, err := s.authorize(ctx, req.Meta, console.OpVerdictsList); err != nil {
		return console.Page[console.Verdict]{}, err
	}
	if err := s.analyticsOn(); err != nil {
		return console.Page[console.Verdict]{}, err
	}
	limit, err := pageLimit(req.PageQuery, maxPage)
	if err != nil {
		return console.Page[console.Verdict]{}, err
	}
	rows, err := s.h.analytics.MarkedValues(ctx, req.Rule)
	if err != nil {
		return console.Page[console.Verdict]{}, mapped(err)
	}
	scope := "verdicts\x00" + req.Rule
	start := 0
	if inner, err := s.uncursor(scope, req.Cursor); err != nil {
		return console.Page[console.Verdict]{}, err
	} else if inner != "" {
		if start, err = strconv.Atoi(inner); err != nil || start < 0 || start > len(rows) {
			return console.Page[console.Verdict]{}, console.Fail(console.ErrInvalid, "invalid cursor")
		}
	}
	end := min(len(rows), start+limit)
	out := console.Page[console.Verdict]{Meta: s.meta(), Items: []console.Verdict{}}
	for _, v := range rows[start:end] {
		out.Items = append(out.Items, console.Verdict{Rule: v.Rule, Fingerprint: v.Value, Verdict: console.VerdictKind(v.Verdict), At: v.At.UTC(), FlowID: v.FlowID, HitID: v.HitID})
	}
	if end < len(rows) {
		out.Next = s.cursor(scope, strconv.Itoa(end))
	}
	return out, nil
}

func ruleProblemOf(p *rulesmgr.Problem) *console.Problem {
	if p == nil {
		return nil
	}
	return &console.Problem{Code: cmpOr(p.Kind, console.CodeInvalid), Message: p.Message, File: p.File, Rule: p.Rule, Field: p.Field, Detail: p.Detail}
}

func (s *Services) status() Status {
	var st Status
	if s.h.info != nil {
		st = s.h.info()
	}
	return st
}

func (s *Services) Status(ctx context.Context, req console.Request) (console.HealthStatus, error) {
	p, err := s.authorize(ctx, req.Meta, console.OpHealthStatus)
	if err != nil {
		return console.HealthStatus{}, err
	}
	st := s.status()
	out := console.HealthStatus{Meta: s.meta(), HostKind: s.host, APIVersion: "v1", Revision: s.revision(), PolicyRevision: visiblePolicyRevision(st.PolicyRevision, has(p, console.ScopeReveal)), Healthy: true,
		MaskStyle: st.MaskStyle,
		Capture: console.CapturePolicy{StoreOriginals: st.StoreOriginals, StoreBodies: st.StoreBodies, BodyLimitBytes: int64(st.BodyLimitBytes),
			HitLimit: journal.HitLimit, HitDetailLimitBytes: journal.BodyLimit, RetentionSeconds: st.RetentionSeconds},
		Dropped: st.Dropped, DiskBytes: st.DiskBytes, Problems: []console.Problem{}}
	if st.JournalMaintenanceError != "" {
		out.Healthy = false
		out.Problems = append(out.Problems, console.Problem{Code: "journal_maintenance_error", Message: st.JournalMaintenanceError})
	}
	if s.h.ruleStatus != nil {
		if p := ruleProblemOf(s.h.ruleStatus().Error); p != nil {
			out.Healthy = false
			out.Problems = append(out.Problems, *p)
		}
	}
	out.TLS.Enabled = st.TLS != nil
	out.TLS.Managed = st.TLS != nil
	return out, nil
}

func (s *Services) SetMaskStyle(ctx context.Context, req console.MaskStyleRequest) (console.MaskStyleResult, error) {
	p, err := s.authorize(ctx, req.Meta, console.OpMaskStyleSet)
	if err != nil {
		return console.MaskStyleResult{}, err
	}
	if s.h.setMaskStyle == nil {
		return console.MaskStyleResult{}, console.ErrNotImplemented
	}
	valid := func(style string) bool { return style == "classic" || style == "enhanced" }
	if !valid(req.Style) || !valid(req.ExpectedStyle) {
		return console.MaskStyleResult{}, console.Fail(console.ErrInvalid, "style and expected_style must be classic or enhanced")
	}
	if err = s.h.setMaskStyle(ctx, req.ExpectedStyle, req.Style); err != nil {
		return console.MaskStyleResult{}, mapped(err)
	}
	slog.Info("mask style updated", "principal", principalName(p), "previous", req.ExpectedStyle, "style", req.Style)
	return console.MaskStyleResult{Meta: s.meta(), Style: req.Style}, nil
}

func (s *Services) RuleStatus(ctx context.Context, req console.Request) (console.RuleStatus, error) {
	if _, err := s.authorize(ctx, req.Meta, console.OpHealthRuleStatus); err != nil {
		return console.RuleStatus{}, err
	}
	if s.h.ruleStatus == nil {
		return console.RuleStatus{}, console.Fail(console.ErrNotFound, "rule status is not available")
	}
	st := s.h.ruleStatus()
	out := console.RuleStatus{Meta: s.meta(), Revision: st.Revision, LoadedAt: st.LoadedAt.UTC(), LoadedBy: string(st.LoadedBy), AttemptAt: st.AttemptAt.UTC(),
		AttemptBy: string(st.AttemptBy), Error: ruleProblemOf(st.Error), Expiry: ruleProblemOf(st.Expiry), Changed: []console.FileChange{},
		Files: []console.FileInfo{}, Orphans: nonNil(st.Orphans), Packs: []console.PackStatus{}, WatchSeconds: st.WatchSeconds}
	for _, c := range st.Changed {
		out.Changed = append(out.Changed, console.FileChange{File: c.File, Change: c.Change})
	}
	for _, f := range st.Files {
		out.Files = append(out.Files, console.FileInfo{Name: f.Name, Kind: f.Kind, Rules: f.Rules})
	}
	packs := st.Packs
	if st.Remote != nil {
		packs = append(packs, *st.Remote)
	}
	for _, p := range packs {
		out.Packs = append(out.Packs, console.PackStatus{ID: p.ID, Name: p.Name, Version: p.Version, Signed: p.Signed, Update: p.Update, Available: p.Available,
			LastFetch: p.LastFetch, Source: p.Source, PreviousDigest: p.Previous, Problem: ruleProblemOf(p.Error)})
	}
	return out, nil
}

// Capabilities intersects the installed services, the deployment and the
// caller's scopes. It describes; every call is still authorized.
func (s *Services) Capabilities(ctx context.Context, req console.Request) (console.CapabilitySet, error) {
	p, err := s.authorize(ctx, req.Meta, console.OpCapabilitiesGet)
	if err != nil {
		return console.CapabilitySet{}, err
	}
	out := console.CapabilitySet{Meta: s.meta(), Model: p.Model, Scopes: p.Scopes, Operations: []console.Operation{},
		Replay: !s.h.hideReplay && s.h.eval.Available() && s.h.control != nil, Transport: s.h.transport}
	for _, r := range console.Routes {
		if s.installed(r.Operation) && p.Allows(r.RequiredScopes...) == nil && hasSurface(r, console.SurfaceListener) && r.Authentication == console.AuthSession {
			out.Operations = append(out.Operations, r.Operation)
		}
	}
	return out, nil
}

func hasSurface(r console.Route, surface console.RouteSurface) bool {
	for _, s := range r.Surfaces {
		if s == surface {
			return true
		}
	}
	return false
}

// installed reports whether the wiring provides an operation.
func (s *Services) installed(op console.Operation) bool {
	h := s.h
	switch op {
	case console.OpMaskStyleSet:
		return h.setMaskStyle != nil
	case console.OpAlertsList:
		return h.alerts != nil
	case console.OpRulesExceptions:
		return h.exceptions != nil
	case console.OpHealthRuleStatus:
		return h.ruleStatus != nil
	case console.OpRulesPackPreview:
		return h.previewPack != nil
	case console.OpRulesHistory, console.OpRulesAudit:
		return h.history != nil
	case console.OpAnalyticsRule, console.OpAnalyticsReport, console.OpVerdictsList:
		return h.analytics.Analytics != nil
	case console.OpVerdictsSet, console.OpJournalSnippet:
		return h.analytics.Analytics != nil && h.control != nil
	case console.OpAnalyticsCosts:
		return h.costs != nil
	case console.OpRulesPromoteCommit:
		return h.control != nil && h.promote
	case console.OpRulesPackApply, console.OpRulesPackRollback, console.OpRulesExceptionAdd, console.OpRulesExceptionRemove,
		console.OpRulesAction, console.OpRulesActions, console.OpRulesReload, console.OpRulesPromotePreview, console.OpRulesSchema,
		console.OpRulesSource, console.OpRulesDraft, console.OpRulesBacktest, console.OpRulesSave, console.OpRulesDelete,
		console.OpRulesValidate, console.OpRulesExamples:
		return h.control != nil
	case console.OpSessionLogin, console.OpSessionLogout, console.OpTicketIssue, console.OpTicketExchange, console.OpTicketRevoke:
		return false
	}
	return true
}

func (s *Services) Alerts(ctx context.Context, req console.Request) (console.AlertsStatus, error) {
	if _, err := s.authorize(ctx, req.Meta, console.OpAlertsList); err != nil {
		return console.AlertsStatus{}, err
	}
	if s.h.alerts == nil {
		return console.AlertsStatus{}, console.Fail(console.ErrNotFound, "alerts are not enabled")
	}
	st := s.h.alerts()
	out := console.AlertsStatus{Meta: s.meta(), Active: st.Active, Alerts: []console.Alert{},
		Webhook: console.WebhookStatus{Configured: st.Webhook.Configured, Failures: st.Webhook.Failures, LastError: st.Webhook.LastError, LastErrorAt: st.Webhook.LastErrorAt.UTC(), LastSuccessAt: st.Webhook.LastSuccessAt.UTC()}}
	for _, a := range st.Alerts {
		out.Alerts = append(out.Alerts, console.Alert{Kind: a.Kind, Rule: a.Rule, Severity: a.Severity, Message: a.Message, At: a.At.UTC(), Resolved: a.Resolved})
	}
	return out, nil
}
