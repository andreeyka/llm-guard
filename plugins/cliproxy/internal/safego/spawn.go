// Package safego contains the outer panic boundary for plugin goroutines.
package safego

// Spawn runs fn on a new goroutine. A panic, including one in fn's deferred
// cleanup, is recovered and reported as panic:<name> without exposing its value.
// In a c-shared library an unrecovered panic would terminate the host process.
func Spawn(onPanic func(string), name string, fn func()) {
	go func() {
		defer func() {
			if recover() != nil && onPanic != nil {
				func() {
					defer func() { _ = recover() }()
					onPanic("panic:" + name)
				}()
			}
		}()
		fn()
	}()
}
