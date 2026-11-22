// Package inspector serves the AI journal API and its embedded read-only viewer.
package inspector

import (
	"context"
	"embed"
	"io/fs"
	"net/http"
	"strings"

	"llm-guard/internal/journal"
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
	// ConsoleAuth tells the viewer to offer signing out.
	ConsoleAuth bool `json:"console_auth"`
	// TLS describes the self-renewing certificate when tls.acme_ip manages it.
	TLS any `json:"tls,omitempty"`
}

func NewHandler(reader Reader, status func() Status) http.Handler {
	api := handlers{reader, status}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/status", api.status)
	mux.HandleFunc("GET /api/v1/stats", api.stats)
	mux.HandleFunc("GET /api/v1/facets", api.facets)
	mux.HandleFunc("GET /api/v1/flows", api.flows)
	mux.HandleFunc("GET /api/v1/flows/{flow}", api.flow)
	mux.HandleFunc("GET /api/v1/flows/{flow}/bodies/{kind}", api.body)
	mux.HandleFunc("GET /api/v1/flows/{flow}/conversation/{kind}", api.conversation)
	mux.HandleFunc("GET /api/v1/rules", api.rules)
	mux.HandleFunc("GET /api/v1/rules/{rule}/hits", api.hits)
	mux.HandleFunc("GET /api/v1/rules/{rule}/versions/{revision}", api.version)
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
