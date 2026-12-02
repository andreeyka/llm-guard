package state

import "context"

type Scope struct{ Project, Upstream, Client string }
type Snapshot struct {
	ChainID string
	// BaseID is an untrusted hint identifying the loaded response used by this turn.
	BaseID      string
	BaseScope   Scope
	BaseChainID string
	Pairs       Pairs
}
type History interface {
	Load(context.Context, Scope, string) (Snapshot, bool, error)
	Save(context.Context, Scope, string, Snapshot) error
	// Renew extends a loaded parent after delivery of an unstored continuation.
	Renew(ctx context.Context, scope Scope, parentID, completedID string, parent Snapshot) error
}
