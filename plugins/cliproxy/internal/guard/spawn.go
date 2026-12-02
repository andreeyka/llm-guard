package guard

import "github.com/andreeyka/llm-guard/plugins/cliproxy/internal/safego"

// spawn is the only background launch path in guard; the shared helper also
// protects deferred cleanup and the panic reporter (TestNoBareGoStatements).
func spawn(onPanic func(string), name string, fn func()) {
	safego.Spawn(onPanic, name, fn)
}
