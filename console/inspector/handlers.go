package inspector

import (
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/evaluation"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/console/alerts"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/rulehistory"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine/domain"
)

type handlers struct {
	alerts      func() alerts.Status
	reader      Reader
	info        func() Status
	exceptions  func() []rulesmgr.ExceptionEntry
	control     RuleControl
	promote     bool
	ruleStatus  func() rulesmgr.Status
	previewPack func(string, bool) (*rulesmgr.Snapshot, *rulesmgr.Snapshot, string, error)
	hideReplay  bool
	history     RuleHistory
	analytics   analyticsView
	costs       func() rulesmgr.Costs
	eval        *evaluation.Service
	snapshot    func() *rulesmgr.Snapshot
	// replaySlots bounds concurrent journal replays (backtests, pack previews).
	replaySlots chan struct{}
	transport   console.UITransportConfig
}

func send(w http.ResponseWriter, data any, err error) {
	if err != nil {
		switch {
		case errors.Is(err, sql.ErrNoRows):
			http.Error(w, "record missing", http.StatusNotFound)
		case errors.Is(err, journal.ErrCursor):
			http.Error(w, "invalid cursor", http.StatusBadRequest)
		default:
			http.Error(w, "journal unavailable", http.StatusInternalServerError)
		}
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(data)
}

// number reads an optional bounded integer query parameter.
func number(r *http.Request, name string, fallback, lo, hi int) (int, bool) {
	q := r.URL.Query()
	if !q.Has(name) {
		return fallback, true
	}
	n, err := strconv.Atoi(q.Get(name))
	return n, err == nil && n >= lo && n <= hi
}

type flowSummary struct {
	ID                  string    `json:"id"`
	Endpoint            string    `json:"endpoint"`
	Format              string    `json:"format"`
	Method              string    `json:"method"`
	Path                string    `json:"path"`
	Status              string    `json:"status"`
	Partial             bool      `json:"partial"`
	Started             time.Time `json:"started"`
	Finished            time.Time `json:"finished"`
	RequestBodyBytes    *int64    `json:"request_body_bytes"`
	RequestProcessingNS *int64    `json:"request_processing_ns"`
	RequestFindings     *int64    `json:"request_findings"`
	ObservedFindings    *int64    `json:"observed_findings,omitempty"`
	ObserveSkipped      bool      `json:"observe_skipped,omitempty"`
}

func summarize(r journal.Record) flowSummary {
	return flowSummary{
		ID: r.ID, Endpoint: r.Endpoint, Format: r.Format, Method: r.Method, Path: r.Path,
		Status: r.Status, Partial: r.Partial, Started: r.Started, Finished: r.Finished,
		RequestBodyBytes: r.RequestBodyBytes, RequestProcessingNS: r.RequestProcessingNS, RequestFindings: r.RequestFindings,
		ObservedFindings: r.ObservedFindings, ObserveSkipped: r.ObserveSkipped,
	}
}

type page[T any] struct {
	Items []T    `json:"items"`
	Next  string `json:"next,omitempty"`
}

func (h handlers) status(w http.ResponseWriter, r *http.Request) {
	var s Status
	if h.info != nil {
		s = h.info()
	}
	s.RuleControl = h.control != nil
	s.RulePromote = s.RuleControl && h.promote
	send(w, s, nil)
}

func (h handlers) stats(w http.ResponseWriter, r *http.Request) {
	stats, err := h.reader.RequestSizeStats(r.Context())
	send(w, stats, err)
}

func (h handlers) facets(w http.ResponseWriter, r *http.Request) {
	f, err := h.reader.Facets(r.Context())
	send(w, f, err)
}

func (h handlers) flows(w http.ResponseWriter, r *http.Request) {
	limit, ok := number(r, "limit", 20, 1, journal.MaxPage)
	if !ok {
		http.Error(w, "invalid limit", http.StatusBadRequest)
		return
	}
	q := r.URL.Query()
	rows, err := h.reader.Flows(r.Context(), journal.FlowQuery{
		Limit: limit, Cursor: q.Get("cursor"), Status: q.Get("status"), Endpoint: q.Get("endpoint"), WithFindings: q.Get("findings") == "1",
	})
	out := page[flowSummary]{Items: make([]flowSummary, 0, len(rows.Items)), Next: rows.Next}
	for _, row := range rows.Items {
		out.Items = append(out.Items, summarize(row))
	}
	send(w, out, err)
}

type bodyInfo struct {
	Available bool `json:"available"`
	Truncated bool `json:"truncated"`
	Bytes     int  `json:"bytes"`
}

type flowDetail struct {
	flowSummary
	Reason           string              `json:"reason"`
	Revision         string              `json:"revision"`
	Mode             string              `json:"mode"`
	MaskStyle        string              `json:"mask_style,omitempty"`
	OriginalsOmitted bool                `json:"originals_omitted"`
	BodiesOmitted    bool                `json:"bodies_omitted"`
	Bodies           map[string]bodyInfo `json:"bodies"`
	Hits             []journal.Hit       `json:"hits"`
}

func bodies(r journal.Record) map[string]journal.Body {
	return map[string]journal.Body{
		"original_request": r.OriginalRequest, "sent_request": r.SentRequest,
		"received_response": r.ReceivedResponse, "client_response": r.ClientResponse,
	}
}

// flow returns metadata and occurrences. Texts are fetched separately so a
// card opens without transferring up to four full bodies.
func (h handlers) flow(w http.ResponseWriter, r *http.Request) {
	row, err := h.reader.Flow(r.Context(), r.PathValue("flow"))
	if err != nil {
		send(w, nil, err)
		return
	}
	d := flowDetail{flowSummary: summarize(row), Reason: row.Reason, Revision: row.Revision, Mode: row.Mode, MaskStyle: row.MaskStyle,
		OriginalsOmitted: row.OriginalsOmitted, BodiesOmitted: row.BodiesOmitted, Bodies: map[string]bodyInfo{}, Hits: row.Hits}
	if d.Hits == nil {
		d.Hits = []journal.Hit{}
	}
	for kind, b := range bodies(row) {
		d.Bodies[kind] = bodyInfo{Available: b.Available, Truncated: b.Truncated, Bytes: len(b.Text)}
	}
	send(w, d, nil)
}

func (h handlers) loadBody(w http.ResponseWriter, r *http.Request) (journal.Body, bool) {
	row, err := h.reader.Flow(r.Context(), r.PathValue("flow"))
	if err != nil {
		send(w, nil, err)
		return journal.Body{}, false
	}
	b, ok := bodies(row)[r.PathValue("kind")]
	if !ok {
		http.NotFound(w, r)
	}
	return b, ok
}

func (h handlers) body(w http.ResponseWriter, r *http.Request) {
	if b, ok := h.loadBody(w, r); ok {
		send(w, b, nil)
	}
}

type conversationPage struct {
	Available bool      `json:"available"`
	Parsed    bool      `json:"parsed"`
	Truncated bool      `json:"truncated"`
	Complete  bool      `json:"complete"`
	Total     int       `json:"total"`
	Start     int       `json:"start"`
	Messages  []Message `json:"messages"`
}

// conversation pages a request body as messages from its end, so a long
// dialog opens on its latest turns: ?before=N&limit=M returns [N-M, N).
func (h handlers) conversation(w http.ResponseWriter, r *http.Request) {
	if k := r.PathValue("kind"); k != "original_request" && k != "sent_request" {
		http.NotFound(w, r)
		return
	}
	limit, ok := number(r, "limit", 10, 1, journal.MaxPage)
	if !ok {
		http.Error(w, "invalid limit", http.StatusBadRequest)
		return
	}
	b, ok := h.loadBody(w, r)
	if !ok {
		return
	}
	out := conversationPage{Available: b.Available, Truncated: b.Truncated, Messages: []Message{}}
	if b.Available {
		c, parsed := ParseConversation(b.Text)
		out.Parsed, out.Complete, out.Total = parsed, c.Complete, len(c.Messages)
		before, ok := number(r, "before", out.Total, 0, out.Total)
		if !ok {
			http.Error(w, "invalid page", http.StatusBadRequest)
			return
		}
		out.Start = max(0, before-limit)
		out.Messages = c.Messages[out.Start:before]
	}
	send(w, out, nil)
}

func (h handlers) rules(w http.ResponseWriter, r *http.Request) {
	rows, err := h.reader.Rules(r.Context())
	if rows == nil {
		rows = []journal.Rule{}
	}
	send(w, rows, err)
}

func (h handlers) hits(w http.ResponseWriter, r *http.Request) {
	limit, ok := number(r, "limit", 20, 1, journal.MaxPage)
	if !ok {
		http.Error(w, "invalid limit", http.StatusBadRequest)
		return
	}
	rows, err := h.reader.Hits(r.Context(), r.PathValue("rule"), limit, r.URL.Query().Get("cursor"))
	if rows.Items == nil {
		rows.Items = []journal.Hit{}
	}
	send(w, page[journal.Hit]{Items: rows.Items, Next: rows.Next}, err)
}

func (h handlers) version(w http.ResponseWriter, r *http.Request) {
	source, err := h.reader.RuleVersion(r.Context(), r.PathValue("rule"), r.PathValue("revision"))
	send(w, struct {
		YAML string `json:"yaml"`
	}{source}, err)
}

// A JSON string may use two six-byte Unicode escapes per rune.
const maxAuditBody = 8 << 10

type changeNote struct {
	Reason string `json:"reason"`
}

func (n changeNote) audit(w http.ResponseWriter, r *http.Request) (rulesmgr.Audit, bool) {
	actor := r.Header.Get("X-LLM-Guard-Actor")
	switch r.Header.Get("X-LLM-Guard-Actor-Encoding") {
	case "":
	case "percent":
		// Fetch requires byte-valued headers; the console escapes UTF-8 names.
		var err error
		actor, err = url.PathUnescape(actor)
		if err != nil {
			http.Error(w, "invalid actor encoding", http.StatusBadRequest)
			return rulesmgr.Audit{}, false
		}
	default:
		http.Error(w, "invalid actor encoding", http.StatusBadRequest)
		return rulesmgr.Audit{}, false
	}
	actor = strings.TrimSpace(actor)
	if !utf8.ValidString(actor) || utf8.RuneCountInString(actor) > 64 || strings.IndexFunc(actor, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		http.Error(w, "invalid actor", http.StatusBadRequest)
		return rulesmgr.Audit{}, false
	}
	if utf8.RuneCountInString(n.Reason) > 500 {
		http.Error(w, "reason too long", http.StatusBadRequest)
		return rulesmgr.Audit{}, false
	}
	// The header is a caller label; the verified identity is the principal
	// RequireKey installed for the console key.
	audit := rulesmgr.Audit{Actor: actor, Reason: strings.TrimSpace(n.Reason), Remote: r.RemoteAddr}
	if p, err := console.PrincipalFromContext(r.Context()); err == nil {
		audit.Principal = principalName(p)
	}
	return audit, true
}

// Zero means the client omitted "for". Every supplied value must be a positive duration.
type switchDuration time.Duration

func (d *switchDuration) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration < time.Minute || duration > 30*24*time.Hour {
		return errors.New("switch duration must be between one minute and thirty days")
	}
	*d = switchDuration(duration)
	return nil
}

type switchRequest struct {
	changeNote
	Action domain.RuleAction `json:"action"`
	For    switchDuration    `json:"for,omitempty"`
}

func (h handlers) switchRules(w http.ResponseWriter, r *http.Request, ids []domain.RuleID, req switchRequest) bool {
	if len(ids) == 0 || len(ids) > 5000 || req.Action.Validate() != nil {
		http.Error(w, "invalid ids or action", http.StatusBadRequest)
		return false
	}
	if req.For != 0 && req.Action == domain.Enforce {
		http.Error(w, "invalid switch duration", http.StatusBadRequest)
		return false
	}
	audit, ok := req.audit(w, r)
	if !ok {
		return false
	}
	if err := h.control.SetActionsFor(ids, req.Action, time.Duration(req.For), audit); err != nil {
		slog.Warn("console rule switch rejected", "rules", len(ids), "action", req.Action, "error", err)
		sendProblem(w, err)
		return false
	}
	slog.Info("rules switched from console", "rules", len(ids), "action", req.Action, "remote", audit.Remote)
	return true
}

func (h handlers) setAction(w http.ResponseWriter, r *http.Request) {
	var req switchRequest
	if readChange(w, r, maxAuditBody, &req) && h.switchRules(w, r, []domain.RuleID{domain.RuleID(r.PathValue("rule"))}, req) {
		send(w, struct {
			Action domain.RuleAction `json:"action"`
		}{req.Action}, nil)
	}
}

func (h handlers) setActions(w http.ResponseWriter, r *http.Request) {
	var req struct {
		switchRequest
		IDs []domain.RuleID `json:"ids"`
	}
	if readChange(w, r, 1<<20, &req) && h.switchRules(w, r, req.IDs, req.switchRequest) {
		send(w, struct {
			Count int `json:"count"`
		}{len(req.IDs)}, nil)
	}
}

func (h handlers) loadStatus(w http.ResponseWriter, r *http.Request) {
	send(w, h.ruleStatus(), nil)
}

// reloadRules rereads the rule files, as SIGHUP does: POST {}.
func (h handlers) reloadRules(w http.ResponseWriter, r *http.Request) {
	var body changeNote
	if !readChange(w, r, maxAuditBody, &body) {
		return
	}
	audit, ok := body.audit(w, r)
	if !ok {
		return
	}
	err := h.control.ReloadAudited(audit)
	slog.Info("rules reload requested from console", "ok", err == nil, "remote", r.RemoteAddr)
	if h.ruleStatus == nil {
		send(w, struct {
			Error *rulesmgr.Problem `json:"error,omitempty"`
		}{rulesmgr.Describe(err)}, nil)
		return
	}
	send(w, h.ruleStatus(), nil)
}

func (h handlers) ruleHistory(w http.ResponseWriter, r *http.Request) {
	limit, ok := number(r, "limit", 50, 1, journal.MaxPage)
	if !ok {
		http.Error(w, "invalid limit", http.StatusBadRequest)
		return
	}
	var before int64
	if v := r.URL.Query().Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			http.Error(w, "invalid cursor", http.StatusBadRequest)
			return
		}
		before = n
	}
	page, err := h.history.List(r.Context(), r.URL.Query().Get("rule"), limit, before)
	if err != nil {
		send(w, nil, err)
		return
	}
	since, err := h.history.Since(r.Context())
	send(w, struct {
		rulehistory.Page
		Since time.Time `json:"since"`
	}{page, since}, err)
}
