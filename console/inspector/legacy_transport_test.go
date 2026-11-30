package inspector

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/andreeyka/llm-guard/console/evaluation"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/engine/rules"
)

func legacyHandler(reader Reader, status func() Status, opts ...Option) *Handler {
	api := handlers{reader: reader, info: status, promote: true, eval: evaluation.New(nil, nil), transport: DefaultTransport(), replaySlots: make(chan struct{}, maxReplays)}
	for _, o := range opts {
		o(&api)
	}
	if err := api.transport.Validate(); err != nil {
		panic(err)
	}
	base := api.transport.BasePath
	mux := http.NewServeMux()
	route := func(method, path string, h http.HandlerFunc) { mux.HandleFunc(method+" "+base+path, h) }
	route("GET", "status", api.status)
	if api.alerts != nil {
		route("GET", "alerts", func(w http.ResponseWriter, r *http.Request) { send(w, api.alerts(), nil) })
	}
	route("GET", "stats", api.stats)
	route("GET", "facets", api.facets)
	route("GET", "flows", api.flows)
	route("GET", "flows/{flow}", api.flow)
	route("GET", "flows/{flow}/bodies/{kind}", api.body)
	route("GET", "flows/{flow}/conversation/{kind}", api.conversation)
	route("GET", "rules", api.rules)
	route("GET", "rules/{rule}/hits", api.hits)
	route("GET", "rules/{rule}/versions/{revision}", api.version)
	if api.exceptions != nil {
		route("GET", "exceptions", func(w http.ResponseWriter, r *http.Request) { send(w, api.exceptions(), nil) })
	}
	if api.ruleStatus != nil {
		route("GET", "rule-status", api.loadStatus)
	}
	if api.previewPack != nil {
		route("POST", "rule-packs/preview", api.packPreview)
	}
	if api.history != nil {
		route("GET", "rule-history", api.ruleHistory)
	}
	if api.analytics.Analytics != nil {
		route("GET", "rules/{rule}/analytics", api.ruleAnalytics)
		route("GET", "rule-report", api.ruleReport)
		if api.control != nil {
			route("PUT", "rules/{rule}/verdicts", api.setVerdict)
			route("GET", "rules/{rule}/verdicts", api.markedValues)
			route("GET", "flows/{flow}/hits/{hit}/snippet", api.hitSnippet)
		}
	}
	if api.costs != nil {
		route("GET", "rule-costs", api.ruleCosts)
	}
	if api.control != nil {
		route("POST", "rule-packs/apply", api.packChange(false))
		route("POST", "rule-packs/rollback", api.packChange(true))
		route("POST", "exceptions", api.changeException)
		route("DELETE", "exceptions", api.changeException)
		route("PUT", "rules/{rule}/action", api.setAction)
		route("PUT", "rule-actions", api.setActions)
		route("POST", "rule-reload", api.reloadRules)
		route("GET", "rule-promote", api.promotionPatch)
		if api.promote {
			route("POST", "rule-promote", api.promoteRules)
		}
		route("GET", "rule-schema", api.ruleSchema)
		route("GET", "rules/{rule}/source", api.ruleSource)
		route("POST", "rule-drafts", api.ruleDraft)
		route("POST", "rule-drafts/backtest", api.ruleBacktest)
		route("PUT", "rules/{rule}", api.saveRule)
		route("DELETE", "rules/{rule}", api.deleteRule)
	}
	h := &Handler{transport: api.transport, assets: map[string]bool{}}
	h.mountAssets(mux)
	h.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		// This test-only pre-authorization transport represents a trusted reader.
		mux.ServeHTTP(w, r.WithContext(journal.WithOriginals(r.Context())))
	})
	return h
}

// Wire types and helpers of the old /api/v1 transport, used only by the
// regression handlers above.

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

type conversationPage struct {
	Available bool      `json:"available"`
	Parsed    bool      `json:"parsed"`
	Truncated bool      `json:"truncated"`
	Complete  bool      `json:"complete"`
	Total     int       `json:"total"`
	Start     int       `json:"start"`
	Messages  []Message `json:"messages"`
}

type changeNote struct {
	Reason string `json:"reason"`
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
	Action rules.RuleAction `json:"action"`
	For    switchDuration   `json:"for,omitempty"`
}
