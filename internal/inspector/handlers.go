package inspector

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"llm-guard/internal/journal"
)

type handlers struct {
	reader  Reader
	dropped func() uint64
}

func send(w http.ResponseWriter, data any, err error) {
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "record missing", 404)
		} else {
			http.Error(w, "journal unavailable", 500)
		}
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(data)
}

func page(w http.ResponseWriter, r *http.Request) (int, int, bool) {
	query := r.URL.Query()
	limit, offset := 100, 0
	var err error
	if query.Has("limit") {
		limit, err = strconv.Atoi(query.Get("limit"))
	}
	if err == nil && query.Has("offset") {
		offset, err = strconv.Atoi(query.Get("offset"))
	}
	if err != nil || limit < 1 || limit > 500 || offset < 0 {
		http.Error(w, "invalid page", 400)
		return 0, 0, false
	}
	return limit, offset, true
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
}

func (h handlers) requestSizeStats(w http.ResponseWriter, r *http.Request) {
	stats, err := h.reader.RequestSizeStats(r.Context())
	send(w, stats, err)
}

func (h handlers) flows(w http.ResponseWriter, r *http.Request) {
	limit, offset, ok := page(w, r)
	if !ok {
		return
	}
	rows, err := h.reader.List(r.Context(), limit, offset)
	out := make([]flowSummary, 0, len(rows))
	for _, row := range rows {
		out = append(out, flowSummary{
			ID: row.ID, Endpoint: row.Endpoint, Format: row.Format, Method: row.Method, Path: row.Path,
			Status: row.Status, Partial: row.Partial, Started: row.Started, Finished: row.Finished,
			RequestBodyBytes: row.RequestBodyBytes, RequestProcessingNS: row.RequestProcessingNS, RequestFindings: row.RequestFindings,
		})
	}
	if h.dropped != nil {
		w.Header().Set("X-Journal-Dropped", strconv.FormatUint(h.dropped(), 10))
	}
	send(w, out, err)
}
func (h handlers) flow(w http.ResponseWriter, r *http.Request) {
	row, err := h.reader.Flow(r.Context(), r.PathValue("flow"))
	send(w, row, err)
}
func (h handlers) rules(w http.ResponseWriter, r *http.Request) {
	rows, err := h.reader.Rules(r.Context())
	if rows == nil {
		rows = []journal.Rule{}
	}
	send(w, rows, err)
}
func (h handlers) hits(w http.ResponseWriter, r *http.Request) {
	limit, offset, ok := page(w, r)
	if !ok {
		return
	}
	rows, err := h.reader.Hits(r.Context(), r.PathValue("rule"), limit, offset)
	if rows == nil {
		rows = []journal.Hit{}
	}
	send(w, rows, err)
}
func (h handlers) version(w http.ResponseWriter, r *http.Request) {
	source, err := h.reader.RuleVersion(r.Context(), r.PathValue("rule"), r.PathValue("revision"))
	send(w, struct {
		YAML string `json:"yaml"`
	}{source}, err)
}
