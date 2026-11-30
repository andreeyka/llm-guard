package engine

import (
	"runtime"
	"testing"
)

// measureCPU runs the benchmark loop on one locked thread and reports its CPU
// time per operation as cpu-ns/op next to the wall time. Wall time on a
// shared machine counts other processes too; thread CPU time does not.
func measureCPU(b *testing.B, loop func()) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	start, ok := threadCPU()
	loop()
	if end, _ := threadCPU(); ok {
		b.ReportMetric(float64(end-start)/float64(b.N), "cpu-ns/op")
	}
}
