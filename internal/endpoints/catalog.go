// Package endpoints matches registered AI operations without changing the forwarded URL.
package endpoints

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"

	"github.com/andreeyka/llm-guard/engine/domain"
	"gopkg.in/yaml.v3"
)

//go:embed builtin.yaml
var Builtin embed.FS

// CompatibleID identifies accepted requests without a catalog endpoint.
const CompatibleID = "compatible"

type Entry struct {
	ID      string            `yaml:"id"`
	URL     string            `yaml:"url"`
	Format  domain.WireFormat `yaml:"format,omitempty"`
	Support string            `yaml:"support,omitempty"`
}

type Catalog struct{ routes []route }

func (c *Catalog) Entries() []Entry {
	entries := make([]Entry, len(c.routes))
	for i, r := range c.routes {
		entries[i] = r.entry
	}
	return entries
}

func Load(builtin, extra fs.FS) (*Catalog, error) {
	c := new(Catalog)
	ids := make(map[string]bool)
	for _, layer := range []fs.FS{builtin, extra} {
		if layer == nil {
			continue
		}
		files, err := fs.ReadDir(layer, ".")
		if err != nil {
			return nil, err
		}
		for _, file := range files {
			if file.IsDir() || !strings.HasSuffix(file.Name(), ".yaml") {
				continue
			}
			raw, err := fs.ReadFile(layer, file.Name())
			if err != nil {
				return nil, err
			}
			var doc struct {
				Endpoints []Entry `yaml:"endpoints"`
			}
			d := yaml.NewDecoder(bytes.NewReader(raw))
			d.KnownFields(true)
			if err = d.Decode(&doc); err != nil {
				return nil, fmt.Errorf("%s: %w", file.Name(), err)
			}
			if !errors.Is(d.Decode(new(any)), io.EOF) || doc.Endpoints == nil {
				return nil, fmt.Errorf("%s: expected one endpoints document", file.Name())
			}
			for _, e := range doc.Endpoints {
				if e.ID == "" || ids[e.ID] {
					return nil, fmt.Errorf("missing or duplicate endpoint id %q", e.ID)
				}
				ids[e.ID] = true
				if e.Format == "" {
					e.Format = "auto"
				}
				if e.Support == "" {
					e.Support = "supported"
				}
				switch e.Format {
				case "auto", domain.WireFormatOpenAIChat, domain.WireFormatOpenAIResponses, domain.WireFormatClaude, domain.WireFormatGemini:
				default:
					return nil, fmt.Errorf("%s: unknown endpoint format %q", e.ID, e.Format)
				}
				if e.Support != "supported" && e.Support != "unsupported" {
					return nil, fmt.Errorf("%s: invalid operation support", e.ID)
				}
				r, err := compile(e)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", e.ID, err)
				}
				for _, old := range c.routes {
					if old.wildcards == r.wildcards && old.overlaps(r) {
						return nil, fmt.Errorf("overlapping endpoints %s and %s", old.entry.ID, r.entry.ID)
					}
				}
				c.routes = append(c.routes, r)
			}
		}
	}
	slices.SortFunc(c.routes, func(a, b route) int {
		if a.wildcards != b.wildcards {
			return a.wildcards - b.wildcards
		}
		return strings.Compare(a.entry.ID, b.entry.ID)
	})
	return c, nil
}
