package console

import "context"

type remoteKey struct{}

// WithRemoteAddress records the transport-observed peer for audit. Adapters
// must not populate this from forwarded or browser-controlled headers.
func WithRemoteAddress(ctx context.Context, remote string) context.Context {
	return context.WithValue(ctx, remoteKey{}, remote)
}

// RemoteAddress returns the peer recorded by WithRemoteAddress, or "".
func RemoteAddress(ctx context.Context) string { s, _ := ctx.Value(remoteKey{}).(string); return s }
