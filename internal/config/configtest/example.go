// Package configtest prepares example configurations for tests.
package configtest

import "strings"

// WithPublicIP replaces the examples' documentation-only IP with a globally
// routable address for ACME validation. Tests must not connect to this address.
func WithPublicIP(source string) string {
	return strings.ReplaceAll(source, "203.0.113.10", "1.1.1.1")
}
