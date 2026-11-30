// Package inspector serves the AI journal API and its embedded viewer. The
// journal is read-only. WithRuleControl enables changes to rules.
package inspector

import (
	"context"
	"embed"
	"github.com/andreeyka/llm-guard/console/evaluation"
	"io/fs"
	"net/http"
	"strings"
	"time"

	"github.com/andreeyka/llm-guard/console/alerts"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/rulehistory"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine/catalog"
	"github.com/andreeyka/llm-guard/engine/domain"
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
	// RuleControl enables the editor, switches, and patch export.
	RuleControl bool `json:"rule_control"`
	// RulePromote tells the viewer it may write a patch into a project file.
	RulePromote bool `json:"rule_promote"`
	// ConsoleAuth tells the viewer to offer signing out.
	ConsoleAuth bool `json:"console_auth"`
	// TLS describes the self-renewing certificate when tls.acme_ip manages it.
	TLS any `json:"tls,omitempty"`
}

// RuleControl switches and edits rules at runtime. *rulesmgr.Manager implements it.
type RuleControl interface {
	ChangePack(source string, rollback bool, digest string, audit rulesmgr.Audit) error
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
	PromotionPatch(string, []domain.RuleID) (rulesmgr.PromotionPreview, error)
	Promote(string, []domain.RuleID, rulesmgr.Audit, ...string) error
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

// WithPackPreview exposes the effective catalog diff and journal counts in read mode too.
func WithPackPreview(f func(string, bool) (*rulesmgr.Snapshot, *rulesmgr.Snapshot, string, error)) Option {
	return func(h *handlers) { h.previewPack = f }
}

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

// WithEvaluation runs drafts, examples, snippets and backtests through the
// engine's public Evaluate. Without it those analyses report not implemented.
func WithEvaluation(s *evaluation.Service) Option { return func(h *handlers) { h.eval = s } }

// WithRulePromotion controls project file writes when rule control is enabled.
func WithRulePromotion(enabled bool) Option { return func(h *handlers) { h.promote = enabled } }

func NewHandler(reader Reader, status func() Status, opts ...Option) http.Handler {
	api := handlers{reader: reader, info: status, promote: true, eval: evaluation.New(nil, nil)}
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
	if api.previewPack != nil {
		mux.HandleFunc("POST /api/v1/rule-packs/preview", api.packPreview)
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
		mux.HandleFunc("POST /api/v1/rule-packs/apply", api.packChange(false))
		mux.HandleFunc("POST /api/v1/rule-packs/rollback", api.packChange(true))
		mux.HandleFunc("POST /api/v1/exceptions", api.changeException)
		mux.HandleFunc("DELETE /api/v1/exceptions", api.changeException)
		mux.HandleFunc("PUT /api/v1/rules/{rule}/action", api.setAction)
		mux.HandleFunc("PUT /api/v1/rule-actions", api.setActions)
		mux.HandleFunc("POST /api/v1/rule-reload", api.reloadRules)
		mux.HandleFunc("GET /api/v1/rule-promote", api.promotionPatch)
		if api.promote {
			mux.HandleFunc("POST /api/v1/rule-promote", api.promoteRules)
		}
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
