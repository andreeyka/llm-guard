package portal

import (
	"bytes"
	"encoding/json"
	"html/template"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"sort"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/ui"
)

var files = ui.Files()

type asset struct {
	body        []byte
	contentType string
}

func (p *Portal) mountAssets() error {
	// Only public transport metadata is embedded. No credential, ticket or
	// session is ever rendered into HTML or a URL.
	bootstrap := struct {
		console.UITransportConfig
		MCOrigins []string        `json:"mc_origins"`
		Routes    []console.Route `json:"routes"`
	}{p.cfg.Transport, p.cfg.MCOrigins, console.Routes}
	bootstrap.Updates = console.UpdatePoll
	bootstrap.PollIntervalMS = 5000
	raw, err := json.Marshal(bootstrap)
	if err != nil {
		return err
	}
	tmpl, err := template.ParseFS(files, "index.html")
	if err != nil {
		return err
	}
	var page bytes.Buffer
	if err = tmpl.Execute(&page, string(raw)); err != nil {
		return err
	}
	p.assets = map[string]asset{p.cfg.Transport.AssetBasePath: {page.Bytes(), "text/html; charset=utf-8"}}
	p.assets[p.cfg.Transport.AssetBasePath+"index.html"] = p.assets[p.cfg.Transport.AssetBasePath]
	return fs.WalkDir(files, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || name == "index.html" {
			return nil
		}
		body, err := fs.ReadFile(files, name)
		if err != nil {
			return err
		}
		p.assets[p.cfg.Transport.AssetBasePath+name] = asset{body, mime.TypeByExtension(path.Ext(name))}
		return nil
	})
}

func (p *Portal) serveAsset(w http.ResponseWriter, r *http.Request) bool {
	a, ok := p.assets[r.URL.Path]
	if !ok || (r.Method != "GET" && r.Method != "HEAD") {
		return false
	}
	w.Header().Set("Content-Type", a.contentType)
	if r.Method == "GET" {
		_, _ = w.Write(a.body)
	}
	return true
}

// ResourceRoutes enumerates public shell files. Host registration must confirm
// every exact path; wildcard resources and directory listings are forbidden.
func (a *CPA) ResourceRoutes() []Registration {
	out := make([]Registration, 0, len(a.p.assets))
	for path := range a.p.assets {
		if path == a.p.cfg.Transport.AssetBasePath {
			continue
		}
		out = append(out, Registration{Method: "GET", Path: path})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// Resource serves an embedded console asset, or 404 when the path names
// none.
func (a *CPA) Resource(w http.ResponseWriter, r *http.Request) {
	a.p.headers(w)
	if !a.p.serveAsset(w, r) {
		http.NotFound(w, r)
	}
}
