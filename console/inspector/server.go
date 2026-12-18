// Package inspector implements the transport-neutral console services: the
// read-only AI journal, analytics, verdicts, health and alerts, and the
// Portal API v2 policy control plane over console/policyctl. Hosts serve it
// through console/portal.
package inspector

import (
	"context"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/alerts"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/policyctl"
)

// Reader is the read side of the AI journal that the services query;
// *journal.Store implements it. [PrivateView] and [MetadataView] wrap a
// Reader to withhold originals or bodies.
type Reader interface {
	RequestSizeStats(context.Context) (journal.RequestSizeStats, error)
	Flows(context.Context, journal.FlowQuery) (journal.FlowPage, error)
	Facets(context.Context) (journal.Facets, error)
	Flow(context.Context, string) (journal.Record, error)
	Rules(context.Context) ([]journal.Rule, error)
	Hits(context.Context, string, int, string) (journal.HitPage, error)
	RuleVersion(context.Context, string, string) (string, error)
}

// Status describes the journal configuration and its health.
type Status struct {
	JournalMaintenanceError string `json:"journal_maintenance_error,omitempty"`
	StoreOriginals          bool   `json:"store_originals"`
	StoreBodies             bool   `json:"store_bodies"`
	RetentionSeconds        int64  `json:"retention_seconds"`
	BodyLimitBytes          int    `json:"body_limit_bytes"`
	Dropped                 uint64 `json:"dropped"`
	DiskBytes               int64  `json:"disk_bytes"`
	// ConsoleAuth tells the viewer to offer signing out.
	ConsoleAuth bool `json:"console_auth"`
	// TLS describes the self-renewing certificate when tls.acme_ip manages it.
	TLS any `json:"tls,omitempty"`
}

// Option configures the services built by the package.
type Option func(*handlers)

// WithAlerts installs the source of the alert status served by
// [Services.Alerts]. Without it the alerts operation is not installed.
func WithAlerts(f func() alerts.Status) Option { return func(h *handlers) { h.alerts = f } }

// WithPolicy installs the policy control plane: the v2 policy, rule-set,
// catalog, builder and exception operations, rule costs and snippets.
func WithPolicy(c *policyctl.Controller) Option { return func(h *handlers) { h.policy = c } }

// WithTransport publishes the mount configuration through capabilities.
func WithTransport(c console.UITransportConfig) Option { return func(h *handlers) { h.transport = c } }

// DefaultTransport is the L listener layout of the proxy.
func DefaultTransport() console.UITransportConfig {
	return console.UITransportConfig{Meta: console.Meta{Schema: console.SchemaV1}, BasePath: "/api/", AssetBasePath: "/",
		Model: console.ModelL, Updates: console.UpdatePoll, PollIntervalMS: 5000}
}
