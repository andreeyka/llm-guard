// Package inspector serves the AI journal and its embedded read-only viewer.
package inspector

import (
	"context"
	"io/fs"
	"net/http"
	"strings"

	"github.com/lqqyt2423/go-mitmproxy/web/client"
	"llm-guard/internal/journal"
)

type Reader interface {
	RequestSizeStats(context.Context) (journal.RequestSizeStats, error)
	List(context.Context, int, int) ([]journal.Record, error)
	Flow(context.Context, string) (journal.Record, error)
	Rules(context.Context) ([]journal.Rule, error)
	Hits(context.Context, string, int, int) ([]journal.Hit, error)
	RuleVersion(context.Context, string, string) (string, error)
}

func NewHandler(reader Reader, dropped func() uint64) http.Handler {
	api := handlers{reader, dropped}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/stats/request-sizes", api.requestSizeStats)
	mux.HandleFunc("GET /api/flows", api.flows)
	mux.HandleFunc("GET /api/flows/{flow}", api.flow)
	mux.HandleFunc("GET /api/rules", api.rules)
	mux.HandleFunc("GET /api/rules/{rule}/hits", api.hits)
	mux.HandleFunc("GET /api/rules/{rule}/versions/{revision}", api.version)

	assets := client.Assets()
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
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}
