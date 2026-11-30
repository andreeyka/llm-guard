package inspector

import (
	"context"
	"github.com/andreeyka/llm-guard/engine"
	"slices"
	"strconv"
	"strings"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/journal"
)

// Capture stages of the proxy journal. The proxy records engine input and
// output and what it received and delivered; provider_wire is unknown to it.
var captureStages = map[console.BodyKind]string{
	console.OriginalRequest: "engine_input", console.SentRequest: "engine_output",
	console.ReceivedResponse: "upstream_received", console.ClientResponse: "client_delivered",
}

var captureKinds = []console.BodyKind{console.OriginalRequest, console.SentRequest, console.ReceivedResponse, console.ClientResponse}

func recordBody(r journal.Record, kind console.BodyKind) journal.Body {
	return bodies(r)[string(kind)]
}

// maskedView reports whether the sent request is safe to show without reveal:
// only a completely scanned request the engine protected is a masked view.
func maskedView(r journal.Record) bool {
	observed := r.ObservedFindings != nil && *r.ObservedFindings > 0
	incomplete := r.Coverage != nil && !r.Coverage.Complete
	return !r.Partial && !r.ObserveSkipped && !observed && !incomplete && r.RequestFindings != nil && (r.Status == "masked" || r.Status == "redacted" || r.Status == "clean")
}

// needsReveal reports whether a body may contain originals.
func needsReveal(r journal.Record, kind console.BodyKind) bool {
	return kind != console.SentRequest || !maskedView(r)
}

func captureOf(r journal.Record, kind console.BodyKind, text bool, revealed bool) console.Capture {
	b := recordBody(r, kind)
	c := console.Capture{Kind: kind, Stage: captureStages[kind], Format: r.Format, Available: b.Available, Truncated: b.Truncated, Complete: b.Available && !b.Truncated}
	switch {
	case b.TotalBytes != nil:
		c.TotalBytes = new(*b.TotalBytes)
	case kind == console.OriginalRequest && r.RequestBodyBytes != nil:
		c.TotalBytes = new(*r.RequestBodyBytes)
	}
	if kind == console.ClientResponse && r.ConfirmedThrough != nil {
		c.ConfirmedThrough = new(*r.ConfirmedThrough)
	}
	switch {
	case !b.Available && r.BodiesOmitted:
		c.OmissionReason = "bodies_not_stored"
	case !b.Available && r.OriginalsOmitted && kind != console.SentRequest:
		c.OmissionReason = "originals_not_stored"
	case !b.Available:
		c.OmissionReason = "not_captured"
	case needsReveal(r, kind) && !revealed:
		c.Available, c.Complete, c.Truncated, c.OmissionReason = false, false, false, "reveal_required"
	case text:
		c.Text = b.Text
	}
	return c
}

// capture applies the privacy policy to a body. Without reveal only a sent
// request may be shown, and only when it is a complete masked view that also
// passes the engine's all-member privateCopy check under the catalog in
// service: observe rules do not replace their values, so a masked status does
// not prove that nothing sensitive remained. Any doubt hides the body.
func (s *Services) capture(ctx context.Context, r journal.Record, kind console.BodyKind, text, revealed bool) console.Capture {
	c := captureOf(r, kind, true, revealed)
	if c.Available && kind == console.SentRequest && !revealed && !s.privateCopyClean(ctx, r, c.Text) {
		c.Available, c.Complete, c.Truncated, c.Text, c.OmissionReason = false, false, false, "", "reveal_required"
	}
	if !text {
		c.Text = ""
	}
	return c
}

func (s *Services) privateCopyClean(ctx context.Context, r journal.Record, body string) bool {
	policy, err := s.policy(ctx)
	if err != nil {
		return false
	}
	doc, endpoint := requestDocument(r)
	doc.Body = []byte(body)
	res, err := s.h.eval.Evaluate(ctx, policy, engine.EvaluationRequest{Kind: engine.EvaluatePrivateCopy,
		PrivateCopy: &engine.PrivateCopyRequest{Document: doc, EndpointID: endpoint, ContainsOnly: true}})
	return err == nil && res.PrivateCopy != nil && !res.PrivateCopy.Contains
}

func spanOf(start, end int, present bool) *console.Span {
	if !present {
		return nil
	}
	return &console.Span{Start: start, End: end}
}

func hitOf(flow string, h journal.Hit, revealed bool) console.Hit {
	out := console.Hit{ID: h.ID, FlowID: cmpOr(h.FlowID, flow), Direction: h.Direction, RuleID: h.RuleID, Revision: h.Revision,
		Type: h.Type, Replacement: h.Replacement, SourceID: h.SourceID, SourceFlowID: h.SourceFlowID,
		Input:   spanOf(h.Start, h.End, h.Start != 0 || h.End != 0),
		Output:  spanOf(h.OutputStart, h.OutputEnd, !h.Observed && (h.OutputStart != 0 || h.OutputEnd != 0)),
		Decoded: spanOf(h.DecodedStart, h.DecodedEnd, h.DecodedStart != 0 || h.DecodedEnd != 0),
		Frame:   h.Frame, Frames: slices.Clone(h.Frames), Observed: h.Observed, CoveredBy: h.CoveredBy, Fingerprint: h.Value, SourceRevision: h.SourceRevision}
	if revealed {
		out.Original, out.Path = h.Original, h.Path
		for _, p := range h.SourceParts {
			out.SourceParts = append(out.SourceParts, console.Span{Start: p.Start, End: p.End})
		}
	}
	return out
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func summaryOf(r journal.Record) console.FlowSummary {
	s := console.FlowSummary{ID: r.ID, RequestID: r.RequestID, AttemptID: r.AttemptID, Endpoint: r.Endpoint, Format: r.Format, Method: r.Method,
		Status: r.Status, Reason: r.Reason, Revision: r.Revision, Mode: r.Mode, MaskStyle: r.MaskStyle, Started: r.Started.UTC(), Finished: r.Finished.UTC(),
		RequestBodyBytes: r.RequestBodyBytes, RequestFindings: r.RequestFindings, ObservedFindings: r.ObservedFindings,
		Timing:  console.Timing{ProcessingNS: r.RequestProcessingNS, MaskNS: r.MaskNS, ObserveNS: r.ObserveNS, CacheNS: r.CacheNS, CacheHit: r.CacheHit},
		Partial: r.Partial}
	// Coverage is what the engine reported. Records written before it was
	// kept carry none: their coverage is unknown and never claimed complete.
	if c := r.Coverage; c != nil {
		s.Coverage = console.Coverage{Complete: c.Complete, Reason: c.Reason, FieldsVisited: c.FieldsVisited, FieldsProtected: c.FieldsProtected,
			FieldsSkipped: c.FieldsSkipped, ObserveSkipped: c.ObserveSkipped, Work: console.WorkCounters(c.Work)}
	} else {
		s.Coverage.Reason = "coverage_unknown"
		if r.ObserveSkipped {
			s.Coverage.ObserveSkipped = 1
		}
	}
	return s
}

func (s *Services) RequestSizeStats(ctx context.Context, req console.Request) (console.RequestSizeStats, error) {
	if _, err := s.authorize(ctx, req.Meta, console.OpJournalStats); err != nil {
		return console.RequestSizeStats{}, err
	}
	st, err := s.h.reader.RequestSizeStats(ctx)
	if err != nil {
		return console.RequestSizeStats{}, mapped(err)
	}
	return console.RequestSizeStats{Meta: s.meta(), Requests: st.Requests, Measured: st.Measured, TotalBytes: st.TotalBytes, MaxBytes: st.MaxBytes,
		TimedRequests: st.TimedRequests, TotalProcessingNS: st.TotalProcessingNS, MaxProcessingNS: st.MaxProcessingNS,
		ScannedRequests: st.ScannedRequests, TotalFindings: st.TotalFindings}, nil
}

func (s *Services) Flows(ctx context.Context, q console.FlowQuery) (console.Page[console.FlowSummary], error) {
	if _, err := s.authorize(ctx, q.Meta, console.OpJournalFlows); err != nil {
		return console.Page[console.FlowSummary]{}, err
	}
	limit, err := pageLimit(q.PageQuery, journal.MaxPage)
	if err != nil {
		return console.Page[console.FlowSummary]{}, err
	}
	scope := "flows\x00" + q.Status + "\x00" + q.Endpoint + "\x00" + strconv.FormatBool(q.WithFindings)
	inner, err := s.uncursor(scope, q.Cursor)
	if err != nil {
		return console.Page[console.FlowSummary]{}, err
	}
	rows, err := s.h.reader.Flows(ctx, journal.FlowQuery{Limit: limit, Cursor: inner, Status: q.Status, Endpoint: q.Endpoint, WithFindings: q.WithFindings})
	if err != nil {
		return console.Page[console.FlowSummary]{}, mapped(err)
	}
	out := console.Page[console.FlowSummary]{Meta: s.meta(), Items: make([]console.FlowSummary, 0, len(rows.Items)), Next: s.cursor(scope, rows.Next)}
	for _, r := range rows.Items {
		out.Items = append(out.Items, summaryOf(r))
	}
	return out, nil
}

func (s *Services) Facets(ctx context.Context, req console.Request) (console.Facets, error) {
	if _, err := s.authorize(ctx, req.Meta, console.OpJournalFacets); err != nil {
		return console.Facets{}, err
	}
	f, err := s.h.reader.Facets(ctx)
	if err != nil {
		return console.Facets{}, mapped(err)
	}
	return console.Facets{Meta: s.meta(), Endpoints: nonNil(f.Endpoints), Statuses: nonNil(f.Statuses)}, nil
}

func nonNil[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}

func (s *Services) flowRecord(ctx context.Context, meta console.Meta, op console.Operation, flow string, reveal bool) (journal.Record, console.Principal, error) {
	p, err := s.authorize(ctx, meta, op, revealScope(reveal)...)
	if err != nil {
		return journal.Record{}, p, err
	}
	if flow == "" {
		return journal.Record{}, p, console.Fail(console.ErrInvalid, "flow is required")
	}
	r, err := s.h.reader.Flow(ctx, flow)
	return r, p, mapped(err)
}

func (s *Services) Flow(ctx context.Context, req console.FlowRequest) (console.FlowDetail, error) {
	r, _, err := s.flowRecord(ctx, req.Meta, console.OpJournalFlow, req.Flow, req.Reveal)
	if err != nil {
		return console.FlowDetail{}, err
	}
	d := console.FlowDetail{Meta: s.meta(), FlowSummary: summaryOf(r), OriginalsOmitted: r.OriginalsOmitted, BodiesOmitted: r.BodiesOmitted,
		Captures: []console.Capture{}, Hits: []console.Hit{}, Shadowed: []console.ShadowedFinding{}, HitsTruncated: r.Partial && len(r.Hits) >= journal.HitLimit}
	if req.Reveal {
		d.Path = r.Path
	}
	for _, k := range captureKinds {
		d.Captures = append(d.Captures, s.capture(ctx, r, k, false, req.Reveal))
	}
	for _, h := range r.Hits {
		d.Hits = append(d.Hits, hitOf(r.ID, h, req.Reveal))
	}
	for _, sh := range r.Shadowed {
		d.Shadowed = append(d.Shadowed, console.ShadowedFinding{Rule: string(sh.Rule), CoveredBy: string(sh.By), Count: uint64(max(sh.Count, 0))})
	}
	d.ShadowedTruncated = r.ShadowedTruncated || len(r.Shadowed) >= journal.ShadowedLimit
	return d, nil
}

func checkKind(kind console.BodyKind, stage string) error {
	want, ok := captureStages[kind]
	if !ok {
		return console.Fail(console.ErrInvalid, "unknown body kind")
	}
	if stage != "" && stage != want {
		return console.Fail(console.ErrNotFound, "no capture at this stage")
	}
	return nil
}

func (s *Services) Body(ctx context.Context, req console.BodyRequest) (console.BodyResponse, error) {
	if err := checkKind(req.Kind, req.Stage); err != nil {
		return console.BodyResponse{}, err
	}
	r, _, err := s.flowRecord(ctx, req.Meta, console.OpJournalBody, req.Flow, req.Reveal)
	if err != nil {
		return console.BodyResponse{}, err
	}
	return console.BodyResponse{Meta: s.meta(), Body: s.capture(ctx, r, req.Kind, true, req.Reveal)}, nil
}

// Conversation pages request messages from the end: nil before is the end,
// 0 the start. A cursor continues towards the start; it excludes before.
func (s *Services) Conversation(ctx context.Context, req console.ConversationRequest) (console.ConversationPage, error) {
	if req.Kind != console.OriginalRequest && req.Kind != console.SentRequest {
		return console.ConversationPage{}, console.Fail(console.ErrInvalid, "conversation reads request bodies only")
	}
	if err := checkKind(req.Kind, req.Stage); err != nil {
		return console.ConversationPage{}, err
	}
	if req.Cursor != "" && req.Before != nil {
		return console.ConversationPage{}, console.Fail(console.ErrInvalid, "cursor and before are exclusive")
	}
	limit, err := pageLimit(req.PageQuery, maxPage)
	if err != nil {
		return console.ConversationPage{}, err
	}
	r, _, err := s.flowRecord(ctx, req.Meta, console.OpJournalConversation, req.Flow, req.Reveal)
	if err != nil {
		return console.ConversationPage{}, err
	}
	scope := "conversation\x00" + req.Flow + "\x00" + string(req.Kind)
	c := s.capture(ctx, r, req.Kind, true, req.Reveal)
	out := console.ConversationPage{Page: console.Page[console.Message]{Meta: s.meta(), Items: []console.Message{}}, Available: c.Available, Truncated: c.Truncated}
	if !c.Available {
		return out, nil
	}
	conv, parsed := ParseConversation(c.Text)
	out.Parsed, out.Complete, out.Total = parsed, conv.Complete, len(conv.Messages)
	before := out.Total
	if req.Before != nil {
		before = *req.Before
	}
	if req.Cursor != "" {
		inner, err := s.uncursor(scope, req.Cursor)
		if err != nil {
			return console.ConversationPage{}, err
		}
		if before, err = strconv.Atoi(inner); err != nil {
			return console.ConversationPage{}, console.Fail(console.ErrInvalid, "invalid cursor")
		}
	}
	if before < 0 || before > out.Total {
		return console.ConversationPage{}, console.Fail(console.ErrInvalid, "before is out of range")
	}
	out.Start = max(0, before-limit)
	for _, m := range conv.Messages[out.Start:before] {
		out.Items = append(out.Items, messageOf(m))
	}
	if out.Start > 0 {
		out.Next = s.cursor(scope, strconv.Itoa(out.Start))
	}
	return out, nil
}

func messageOf(m Message) console.Message {
	out := console.Message{Index: m.Index, Role: m.Role, Parts: make([]console.MessagePart, 0, len(m.Parts))}
	var text []string
	for _, p := range m.Parts {
		out.Parts = append(out.Parts, console.MessagePart{Kind: p.Kind, Name: p.Name, Text: p.Text})
		if p.Kind == "text" {
			text = append(text, p.Text)
		}
	}
	out.Text = strings.Join(text, "\n")
	return out
}

func (s *Services) Hits(ctx context.Context, req console.HitsRequest) (console.Page[console.Hit], error) {
	if _, err := s.authorize(ctx, req.Meta, console.OpJournalHits, revealScope(req.Reveal)...); err != nil {
		return console.Page[console.Hit]{}, err
	}
	limit, err := pageLimit(req.PageQuery, journal.MaxPage)
	if err != nil {
		return console.Page[console.Hit]{}, err
	}
	scope := "hits\x00" + req.Rule
	inner, err := s.uncursor(scope, req.Cursor)
	if err != nil {
		return console.Page[console.Hit]{}, err
	}
	rows, err := s.h.reader.Hits(ctx, req.Rule, limit, inner)
	if err != nil {
		return console.Page[console.Hit]{}, mapped(err)
	}
	out := console.Page[console.Hit]{Meta: s.meta(), Items: make([]console.Hit, 0, len(rows.Items)), Next: s.cursor(scope, rows.Next)}
	for _, h := range rows.Items {
		out.Items = append(out.Items, hitOf(h.FlowID, h, req.Reveal))
	}
	return out, nil
}

// RuleVersion returns the immutable source a hit was found with. Without the
// reveal scope the rule's examples, which may be real values, are removed.
func (s *Services) RuleVersion(ctx context.Context, req console.RuleVersionRequest) (console.RuleSource, error) {
	p, err := s.authorize(ctx, req.Meta, console.OpJournalRuleVersion)
	if err != nil {
		return console.RuleSource{}, err
	}
	src, err := s.h.reader.RuleVersion(ctx, req.Rule, req.Revision)
	if err != nil {
		return console.RuleSource{}, mapped(err)
	}
	out := console.RuleSource{Meta: s.meta(), Rule: req.Rule, Revision: req.Revision, YAML: src, Source: "journal"}
	if !has(p, console.ScopeReveal) {
		out.YAML = withoutExamples(src)
	}
	out.Model = modelJSON(out.YAML)
	return out, nil
}

func (s *Services) HitSnippet(ctx context.Context, req console.SnippetRequest) (console.Snippet, error) {
	if _, err := s.authorize(ctx, req.Meta, console.OpJournalSnippet); err != nil {
		return console.Snippet{}, err
	}
	if s.h.control == nil || s.h.analytics.Analytics == nil {
		return console.Snippet{}, console.Fail(console.ErrNotFound, "snippets need rule control and analytics")
	}
	res, problem := s.h.snippet(ctx, req.Flow, req.Hit)
	if problem != nil {
		return console.Snippet{}, problem.ServiceError
	}
	return console.Snippet{Meta: s.meta(), Text: res.Text, Rule: res.Rule, Fingerprint: res.Value}, nil
}
