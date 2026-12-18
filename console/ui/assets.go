// Package ui embeds the single console frontend used by all delivery models.
package ui

import (
	"embed"
	"io/fs"
)

//go:embed web
var embedded embed.FS

// Files returns the embedded frontend files rooted at the web directory.
func Files() fs.FS {
	f, err := fs.Sub(embedded, "web")
	if err != nil {
		panic(err)
	}
	return f
}
