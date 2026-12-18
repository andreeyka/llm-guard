package inspector

import (
	"context"
	"log/slog"
	"strconv"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/journal"
)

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

// Report returns per-rule statistics and the flow count, plus rule costs
// when the policy control plane is installed. It fails with not found when
// analytics are not enabled.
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
	if s.h.policy != nil {
		c := s.h.policy.Costs()
		c.Meta = s.meta()
		out.Costs = &c
	}
	return out, nil
}

// Costs returns the rule costs of the policy control plane. It fails with
// not found when no policy control plane is installed.
func (s *Services) Costs(ctx context.Context, req console.Request) (console.Costs, error) {
	if _, err := s.authorize(ctx, req.Meta, console.OpAnalyticsCosts); err != nil {
		return console.Costs{}, err
	}
	if s.h.policy == nil {
		return console.Costs{}, console.Fail(console.ErrNotFound, "rule costs are not available")
	}
	out := s.h.policy.Costs()
	out.Meta = s.meta()
	return out, nil
}

// SetVerdict marks a value fingerprint. It annotates journal values, not
// the policy: expected_version is required but not compared.
func (s *Services) SetVerdict(ctx context.Context, req console.VerdictRequest) (console.ChangeResult, error) {
	p, err := s.authorize(ctx, req.Meta, console.OpVerdictsSet)
	if err != nil {
		return console.ChangeResult{}, err
	}
	if req.ExpectedVersion == "" {
		return console.ChangeResult{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "expected_version", Message: "expected_version is required"}
	}
	if err := s.analyticsOn(); err != nil {
		return console.ChangeResult{}, err
	}
	v := req.Verdict
	if len(v.Fingerprint) != 16 || len(v.FlowID) > 64 || len(v.HitID) > 16 || v.Rule == "" {
		return console.ChangeResult{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "verdict", Message: "invalid verdict"}
	}
	if err := s.h.analytics.SetVerdict(ctx, journal.Verdict{Rule: v.Rule, Value: v.Fingerprint, Verdict: string(v.Verdict), FlowID: v.FlowID, HitID: v.HitID}); err != nil {
		return console.ChangeResult{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "verdict", Message: "invalid verdict"}
	}
	id := auditID()
	slog.Info("verdict recorded", "principal", principalName(p), "rule", v.Rule, "verdict", v.Verdict, "audit_id", id)
	return console.ChangeResult{Meta: s.meta(), Revision: s.revision(), AuditID: id}, nil
}

// principalName is how a verified identity is recorded: "model:subject".
func principalName(p console.Principal) string { return string(p.Model) + ":" + p.Subject }

// revision is the PolicyStore version as a string, "" without a policy.
func (s *Services) revision() string {
	if s.h.policy == nil {
		return ""
	}
	return strconv.FormatInt(s.h.policy.Current().Version, 10)
}

// MarkedValues returns one page of the value verdicts of a rule, newest
// first. It fails with not found when analytics are not enabled.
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

func (s *Services) status() Status {
	var st Status
	if s.h.info != nil {
		st = s.h.info()
	}
	return st
}

// Status reports the capture policy, journal health and, with the policy
// control plane, the policy version and capabilities. Healthy is false when
// the policy could not be applied or journal maintenance failed; each such
// condition is listed in Problems.
func (s *Services) Status(ctx context.Context, req console.Request) (console.HealthStatus, error) {
	p, err := s.authorize(ctx, req.Meta, console.OpHealthStatus)
	if err != nil {
		return console.HealthStatus{}, err
	}
	st := s.status()
	out := console.HealthStatus{Meta: s.meta(), HostKind: s.host, APIVersion: "v2", Healthy: true,
		Capture: console.CapturePolicy{StoreOriginals: st.StoreOriginals, StoreBodies: st.StoreBodies, BodyLimitBytes: int64(st.BodyLimitBytes),
			HitLimit: journal.HitLimit, HitDetailLimitBytes: journal.BodyLimit, RetentionSeconds: st.RetentionSeconds},
		Dropped: st.Dropped, DiskBytes: st.DiskBytes, Problems: []console.Problem{}}
	if c := s.h.policy; c != nil {
		ps := c.Status()
		out.HostKind = ps.Host.HostKind
		out.PolicyVersion = ps.Version
		out.CompiledRevision = visiblePolicyRevision(ps.CompiledRevision, has(p, console.ScopeReveal))
		out.RuleSetsUpdatesAvailable = ps.UpdatesAvailable
		out.HostCapabilities = ps.Host
		out.RuleControl = has(p, console.ScopeEdit)
		if ps.LastError != "" {
			out.Healthy = false
			out.Problems = append(out.Problems, console.Problem{Code: "policy_not_applied", Message: ps.LastError})
		}
	}
	if st.JournalMaintenanceError != "" {
		out.Healthy = false
		out.Problems = append(out.Problems, console.Problem{Code: "journal_maintenance_error", Message: st.JournalMaintenanceError})
	}
	out.TLS.Enabled = st.TLS != nil
	out.TLS.Managed = st.TLS != nil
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
		Replay: !s.h.hideReplay && s.h.policy != nil, Transport: s.h.transport}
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
	case console.OpAlertsList:
		return h.alerts != nil
	case console.OpAnalyticsRule, console.OpAnalyticsReport, console.OpVerdictsList, console.OpVerdictsSet:
		return h.analytics.Analytics != nil
	case console.OpJournalSnippet:
		return h.analytics.Analytics != nil && h.policy != nil
	case console.OpAnalyticsCosts:
		return h.policy != nil
	case console.OpSessionLogin, console.OpSessionLogout, console.OpTicketIssue, console.OpTicketExchange, console.OpTicketRevoke:
		return false
	}
	if policyOperation(op) {
		return h.policy != nil
	}
	return true
}

// Alerts returns the current alert status with times in UTC. It fails with
// not found when alerts are not enabled.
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
