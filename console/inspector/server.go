// Package inspector serves the AI journal API and its embedded viewer. The
// journal is read-only. WithRuleControl enables changes to rules.
package inspector

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"html/template"
	"io/fs"
	"net/http"
	"time"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/alerts"
	"github.com/andreeyka/llm-guard/console/evaluation"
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
	ReloadAudited(rulesmgr.Audit) error
	Guard(expected string, f func(revision string) error) error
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
	Find(ctx context.Context, f rulehistory.Filter, limit int, before int64) (rulehistory.Page, error)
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
		h.snapshot = c.Snapshot
	}
}

// WithSnapshots gives a read-only console the catalog in service: its
// revision and the policy that evaluations (privateCopy) run against.
func WithSnapshots(f func() *rulesmgr.Snapshot) Option { return func(h *handlers) { h.snapshot = f } }

// WithExceptions exposes the effective list in a read-only console.
func WithExceptions(f func() []rulesmgr.ExceptionEntry) Option {
	return func(h *handlers) { h.exceptions = f }
}

// WithEvaluation runs drafts, examples, snippets and backtests through the
// engine's public Evaluate. Without it those analyses report not implemented.
func WithEvaluation(s *evaluation.Service) Option { return func(h *handlers) { h.eval = s } }

// WithRulePromotion controls project file writes when rule control is enabled.
func WithRulePromotion(enabled bool) Option { return func(h *handlers) { h.promote = enabled } }

// maxReplays is how many journal replays run at once; more wait for a slot
// until their deadline.
const maxReplays = 2

// WithTransport mounts the API under BasePath and the viewer under
// AssetBasePath, and publishes the config to the viewer as its bootstrap.
// The default is the L listener of the proxy: /api/v1/ and /.
func WithTransport(c console.UITransportConfig) Option { return func(h *handlers) { h.transport = c } }

// DefaultTransport is the L listener layout of the proxy.
func DefaultTransport() console.UITransportConfig {
	return console.UITransportConfig{Meta: console.Meta{Schema: console.SchemaV1}, BasePath: "/api/v1/", AssetBasePath: "/",
		Model: console.ModelL, Updates: console.UpdatePoll, PollIntervalMS: 5000}
}

// Handler is the console's HTTP transport for one mount: the API routes under
// the base path and each viewer asset at its exact path under the asset base.
type Handler struct {
	http.Handler
	transport console.UITransportConfig
	assets    map[string]bool
}

// Transport is the mount and bootstrap configuration this handler serves.
func (h *Handler) Transport() console.UITransportConfig { return h.transport }

// Public reports whether r asks for a viewer asset. Assets hold no journal
// data, so a sign-in screen can load before authentication.
func (h *Handler) Public(r *http.Request) bool {
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) && h.assets[r.URL.Path]
}

// NewHandler builds the transport. It panics on an invalid transport, which
// the host validates with UITransportConfig.Validate while reading its config.
func NewHandler(reader Reader, status func() Status, opts ...Option) *Handler {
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
		mux.ServeHTTP(w, r)
	})
	return h
}

var indexTemplate = template.Must(template.ParseFS(webFiles, "web/index.html"))

// mountAssets registers every viewer file at its exact path. There is no
// catch-all: an unknown path is 404, not the viewer or a directory listing.
// The index page carries the transport bootstrap in a meta tag, so the
// viewer needs no inline script and CSP keeps script-src 'self'.
func (h *Handler) mountAssets(mux *http.ServeMux) {
	assets, err := fs.Sub(webFiles, "web")
	if err != nil {
		panic(err)
	}
	bootstrap, err := json.Marshal(h.transport)
	if err != nil {
		panic(err)
	}
	var index bytes.Buffer
	if err := indexTemplate.Execute(&index, string(bootstrap)); err != nil {
		panic(err)
	}
	page := index.Bytes()
	root := h.transport.AssetBasePath
	mux.HandleFunc("GET "+root+"{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(page)
	})
	h.assets[root] = true
	err = fs.WalkDir(assets, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || name == "index.html" {
			return err
		}
		h.assets[root+name] = true
		mux.HandleFunc("GET "+root+name, func(w http.ResponseWriter, r *http.Request) { http.ServeFileFS(w, r, assets, name) })
		return nil
	})
	if err != nil {
		panic(err)
	}
}
