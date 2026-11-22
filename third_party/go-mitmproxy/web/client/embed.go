// Package client contains the read-only journal build of the go-mitmproxy viewer.
package client

import (
	"embed"
	"io/fs"
)

//go:embed build
var files embed.FS

func Assets() fs.FS {
	assets, err := fs.Sub(files, "build")
	if err != nil {
		panic(err)
	}
	return assets
}
