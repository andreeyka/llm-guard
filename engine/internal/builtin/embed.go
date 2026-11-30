// Package builtin holds only the embedded, versioned policy data.
package builtin

import "embed"

// FS contains the build-time rule catalog; runtime filesystem access is not used.
//
//go:embed *.yaml
var FS embed.FS
