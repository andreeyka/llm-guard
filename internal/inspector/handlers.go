package inspector

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"time"

	"llm-guard/internal/alerts"
	"llm-guard/internal/domain"
	"llm-guard/internal/journal"
	"llm-guard/internal/rulehistory"
	"llm-guard/internal/rulesmgr"
)

type handlers struct {
	alerts     func() alerts.Status
	reader     Reader
	info       func() Status
	control    RuleControl
	ruleStatus func() rulesmgr.Status
	history    RuleHistory
	analytics  analyticsView
	costs      func() rulesmgr.Costs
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
	d := flowDetail{flowSummary: summarize(row), Reason: row.Reason, Revision: row.Revision, Mode: row.Mode,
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

// setAction switches one rule: PUT {"action":"enforce"|"observe"|"disabled"}. The JSON
// body forces a CORS preflight the console never answers, and sameOrigin
// covers browsers that skip it.
func (h handlers) setAction(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		http.Error(w, "cross-site request", http.StatusForbidden)
		return
	}
	if t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || t != "application/json" {
		http.Error(w, "expected application/json", http.StatusUnsupportedMediaType)
		return
	}
	var body struct {
		Action domain.RuleAction `json:"action"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil || body.Action.Validate() != nil {
		http.Error(w, "invalid action", http.StatusBadRequest)
		return
	}
	id := domain.RuleID(r.PathValue("rule"))
	err := h.control.SetAction(id, body.Action)
	switch {
	case errors.Is(err, rulesmgr.ErrUnknownRule):
		http.Error(w, "unknown rule", http.StatusNotFound)
		return
	case err != nil:
		slog.Error("console rule switch failed", "rule", id, "action", body.Action, "error", err)
		http.Error(w, "rule could not be applied", http.StatusUnprocessableEntity)
		return
	}
	slog.Info("rule switched from console", "rule", id, "action", body.Action, "remote", r.RemoteAddr)
	send(w, body, nil)
}

// setActions switches several rules at once: PUT {"ids": [...], "action": "..."}.
// Either every rule changes or none does.
func (h handlers) setActions(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs    []domain.RuleID   `json:"ids"`
		Action domain.RuleAction `json:"action"`
	}
	if !readChange(w, r, 1<<20, &body) {
		return
	}
	if len(body.IDs) == 0 || len(body.IDs) > 5000 || body.Action.Validate() != nil {
		http.Error(w, "invalid ids or action", http.StatusBadRequest)
		return
	}
	if err := h.control.SetActions(body.IDs, body.Action); err != nil {
		slog.Warn("console bulk switch rejected", "rules", len(body.IDs), "action", body.Action, "error", err)
		sendProblem(w, err)
		return
	}
	slog.Info("rules switched from console", "rules", len(body.IDs), "action", body.Action, "remote", r.RemoteAddr)
	send(w, struct {
		Count int `json:"count"`
	}{len(body.IDs)}, nil)
}

func (h handlers) loadStatus(w http.ResponseWriter, r *http.Request) {
	send(w, h.ruleStatus(), nil)
}

// reloadRules rereads the rule files, as SIGHUP does: POST {}.
func (h handlers) reloadRules(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !readChange(w, r, 1<<10, &body) {
		return
	}
	err := h.control.ReloadBy(rulesmgr.TriggerManual)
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
