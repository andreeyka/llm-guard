package journal

import "context"

// Disclosed reports whether the caller explicitly requested original data.
func Disclosed(ctx context.Context) bool { return disclose(ctx) }
