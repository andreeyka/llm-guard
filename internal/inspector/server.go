// Package inspector serves the AI journal API and its embedded viewer. The
// journal is read-only; the only writes are switching and editing rules, and
// only when the caller passes WithRuleControl.
package inspector

import (
	"context"
	"embed"
	"io/fs"
	"net/http"
	"strings"
	"time"

	"llm-guard/internal/alerts"
	"llm-guard/internal/catalog"
	"llm-guard/internal/domain"
	"llm-guard/internal/journal"
	"llm-guard/internal/rulehistory"
	"llm-guard/internal/rulesmgr"
)

//go:embed web
var webFiles embed.FS

type Reader interface {
	RequestSizeStats(context.Context) (journal.RequestSizeStats, error)
	Flows(context.Context, journal.FlowQuery) (journal.FlowPage, error)
	Facets(context.Context) (journal.Facets, error)
	Flow(context.Context, string) (journal.Record, error)
	Rules(context.Context) ([]journal.Rule, error)
	Hits(context.Context, string, int, string) (journal.HitPage, error)
	RuleVersion(context.Context, string, string) (string, error)
}

// Status describes the journal configuration and its health to the viewer.
type Status struct {
	StoreOriginals   bool   `json:"store_originals"`
	StoreBodies      bool   `json:"store_bodies"`
	RetentionSeconds int64  `json:"retention_seconds"`
	BodyLimitBytes   int    `json:"body_limit_bytes"`
	Dropped          uint64 `json:"dropped"`
	DiskBytes        int64  `json:"disk_bytes"`
	// RuleControl tells the viewer it may switch rules on and off.
	RuleControl bool `json:"rule_control"`
	// ConsoleAuth tells the viewer to offer signing out.
	ConsoleAuth bool `json:"console_auth"`
	// TLS describes the self-renewing certificate when tls.acme_ip manages it.
	TLS any `json:"tls,omitempty"`
}

// RuleControl switches and edits rules at runtime. *rulesmgr.Manager implements it.
type RuleControl interface {
	Snapshot() *rulesmgr.Snapshot
	SetActionsFor([]domain.RuleID, domain.RuleAction, time.Duration, rulesmgr.Audit) error
	ReloadBy(rulesmgr.Trigger) error
	Source(domain.RuleID) (rulesmgr.RuleSource, error)
	Draft(source []byte, replaces domain.RuleID) (*rulesmgr.Draft, error)
	SaveRule(source []byte, replaces domain.RuleID, audit ...rulesmgr.Audit) (domain.RuleID, error)
	SaveRuleAtVersion(source []byte, replaces domain.RuleID, version string, audit rulesmgr.Audit) (domain.RuleID, error)
	DeleteRule(domain.RuleID, ...rulesmgr.Audit) error
	Exceptions() []rulesmgr.ExceptionEntry
	AddException(catalog.Exception, rulesmgr.Audit) error
	RemoveException(catalog.Exception, rulesmgr.Audit) error
}

// RuleHistory lists recorded rule changes. *rulehistory.Store implements it.
type RuleHistory interface {
	List(ctx context.Context, rule string, limit int, before int64) (rulehistory.Page, error)
	Since(context.Context) (time.Time, error)
}

type Option func(*handlers)

func WithAlerts(f func() alerts.Status) Option { return func(h *handlers) { h.alerts = f } }

// WithRuleStatus shows the state of the rule files and of the last load.
func WithRuleStatus(f func() rulesmgr.Status) Option { return func(h *handlers) { h.ruleStatus = f } }

// WithRuleHistory serves the recorded changes of the catalog.
func WithRuleHistory(s RuleHistory) Option { return func(h *handlers) { h.history = s } }

// WithRuleControl lets the console switch rules on and off and edit them.
func WithRuleControl(c RuleControl) Option {
	return func(h *handlers) {
		h.control = c
		h.exceptions = c.Exceptions
	}
}

// WithExceptions exposes the effective list in a read-only console.
func WithExceptions(f func() []rulesmgr.ExceptionEntry) Option {
	return func(h *handlers) { h.exceptions = f }
}

func NewHandler(reader Reader, status func() Status, opts ...Option) http.Handler {
	api := handlers{reader: reader, info: status}
	for _, o := range opts {
		o(&api)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/status", api.status)
	if api.alerts != nil {
		mux.HandleFunc("GET /api/v1/alerts", func(w http.ResponseWriter, r *http.Request) { send(w, api.alerts(), nil) })
	}
	mux.HandleFunc("GET /api/v1/stats", api.stats)
	mux.HandleFunc("GET /api/v1/facets", api.facets)
	mux.HandleFunc("GET /api/v1/flows", api.flows)
	mux.HandleFunc("GET /api/v1/flows/{flow}", api.flow)
	mux.HandleFunc("GET /api/v1/flows/{flow}/bodies/{kind}", api.body)
	mux.HandleFunc("GET /api/v1/flows/{flow}/conversation/{kind}", api.conversation)
	mux.HandleFunc("GET /api/v1/rules", api.rules)
	mux.HandleFunc("GET /api/v1/rules/{rule}/hits", api.hits)
	mux.HandleFunc("GET /api/v1/rules/{rule}/versions/{revision}", api.version)
	if api.exceptions != nil {
		mux.HandleFunc("GET /api/v1/exceptions", func(w http.ResponseWriter, r *http.Request) { send(w, api.exceptions(), nil) })
	}
	if api.ruleStatus != nil {
		mux.HandleFunc("GET /api/v1/rule-status", api.loadStatus)
	}
	if api.history != nil {
		mux.HandleFunc("GET /api/v1/rule-history", api.ruleHistory)
	}
	if api.analytics.Analytics != nil {
		mux.HandleFunc("GET /api/v1/rules/{rule}/analytics", api.ruleAnalytics)
		mux.HandleFunc("GET /api/v1/rule-report", api.ruleReport)
		if api.control != nil {
			mux.HandleFunc("PUT /api/v1/rules/{rule}/verdicts", api.setVerdict)
			mux.HandleFunc("GET /api/v1/rules/{rule}/verdicts", api.markedValues)
			mux.HandleFunc("GET /api/v1/flows/{flow}/hits/{hit}/snippet", api.hitSnippet)
		}
	}
	if api.costs != nil {
		mux.HandleFunc("GET /api/v1/rule-costs", api.ruleCosts)
	}
	if api.control != nil {
		mux.HandleFunc("POST /api/v1/exceptions", api.changeException)
		mux.HandleFunc("DELETE /api/v1/exceptions", api.changeException)
		mux.HandleFunc("PUT /api/v1/rules/{rule}/action", api.setAction)
		mux.HandleFunc("PUT /api/v1/rule-actions", api.setActions)
		mux.HandleFunc("POST /api/v1/rule-reload", api.reloadRules)
		mux.HandleFunc("GET /api/v1/rule-schema", api.ruleSchema)
		mux.HandleFunc("GET /api/v1/rules/{rule}/source", api.ruleSource)
		mux.HandleFunc("POST /api/v1/rule-drafts", api.ruleDraft)
		mux.HandleFunc("POST /api/v1/rule-drafts/backtest", api.ruleBacktest)
		mux.HandleFunc("PUT /api/v1/rules/{rule}", api.saveRule)
		mux.HandleFunc("DELETE /api/v1/rules/{rule}", api.deleteRule)
	}
	mux.HandleFunc("GET /api/", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })

	assets, err := fs.Sub(webFiles, "web")
	if err != nil {
		panic(err)
	}
	static := http.FileServerFS(assets)
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/")
		if path != "" {
			info, err := fs.Stat(assets, path)
			if err != nil || info.IsDir() {
				http.NotFound(w, r)
				return
			}
		}
		static.ServeHTTP(w, r)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}
