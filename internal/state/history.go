package state

import "context"

type Scope struct{ Project, Upstream, Client string }
type Snapshot struct {
	ChainID string
	Pairs   Pairs
}
type History interface {
	Load(context.Context, Scope, string) (Snapshot, bool, error)
	Save(context.Context, Scope, string, Snapshot) error
}
